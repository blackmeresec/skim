package yarnlock

import (
	"bytes"

	"blackmere.dev/skim/lockfile"
)

const classicFormat = "yarn.lock, version 1 (yarn classic)"

type classicEntry struct {
	num         int
	name        []byte
	alias       []byte
	registry    bool
	version     []byte
	resolved    []byte
	hasVersion  bool
	hasResolved bool
}

type classicReader struct {
	collector
	entry *classicEntry
	inMap bool
}

func readClassic(data []byte) (lockfile.Result, error) {
	var r classicReader
	lines := lineReader{rest: data}
	for {
		l, ok, err := lines.content()
		if err != nil {
			return lockfile.Result{}, err
		}
		if !ok {
			break
		}
		if err := r.line(l); err != nil {
			return lockfile.Result{}, err
		}
	}
	if err := r.finish(); err != nil {
		return lockfile.Result{}, err
	}
	return r.result(classicFormat), nil
}

func (r *classicReader) line(l line) error {
	switch {
	case l.indent == 0:
		if err := r.finish(); err != nil {
			return err
		}
		if err := r.count(); err != nil {
			return err
		}
		entry, err := classicHeader(l)
		r.entry, r.inMap = entry, false
		return err
	case r.entry == nil:
		return malformed(l.num, "a field with no entry above it")
	case l.indent == 2:
		return r.field(l)
	case l.indent == 4 && r.inMap:
		if _, _, opens, ok := classicPair(l.text); !ok || opens {
			return malformed(l.num, "an item of a map that yarn would not write")
		}
		return nil
	}
	return malformed(l.num, "an indentation yarn does not write there")
}

func (r *classicReader) field(l line) error {
	key, value, opens, ok := classicPair(l.text)
	if !ok {
		return malformed(l.num, "a field that yarn would not write")
	}
	r.inMap = opens
	if opens {
		return nil
	}
	e := r.entry
	switch string(key) {
	case "version":
		if e.hasVersion {
			return malformed(l.num, "a second version in one entry")
		}
		e.version, e.hasVersion = value, true
	case "resolved":
		if e.hasResolved {
			return malformed(l.num, "a second resolved in one entry")
		}
		e.resolved, e.hasResolved = value, true
	}
	return nil
}

func (r *classicReader) finish() error {
	e := r.entry
	if e == nil {
		return nil
	}
	r.entry = nil
	if !e.hasVersion {
		return malformed(e.num, "an entry with no version")
	}

	cut, _, _ := bytes.Cut(e.resolved, []byte("#"))
	address := string(cut)
	from, host := lockfile.RegistryOf(lockfile.NPM, address)

	var fetched named
	if name, version, ok := lockfile.TarballIdentity(address); ok {
		fetched = named{name: name, version: version}
	}
	switch {
	case from == lockfile.NotRegistry, !e.registry && fetched.name == "":
		r.notRegistry++
		return nil
	case !e.registry:

		return r.addEach(from, host, e.num, fetched)
	}

	stated := named{name: string(e.name), version: string(e.version)}
	if len(e.alias) > 0 {
		stated.name = string(e.alias)
	}
	return r.addEach(from, host, e.num, stated, fetched)
}

func classicHeader(l line) (*classicEntry, error) {
	rest, ok := bytes.CutSuffix(l.text, []byte(":"))
	if !ok {
		return nil, malformed(l.num, "a header that does not end with a colon")
	}
	e := &classicEntry{num: l.num}
	for first := true; ; first = false {
		var spec []byte
		spec, rest, ok = specifier(rest)
		if !ok {
			return nil, malformed(l.num, "a specifier that yarn would not write")
		}
		name, rng := splitName(spec)
		if first {
			e.name = name
			if target, isAlias := bytes.CutPrefix(rng, []byte("npm:")); isAlias {
				e.alias, _ = splitName(target)
			}
		}
		e.registry = e.registry || registryRange(rng)
		if len(rest) == 0 {
			return e, nil
		}
		rest, ok = bytes.CutPrefix(rest, []byte(","))
		if !ok {
			return nil, malformed(l.num, "specifiers that are not separated by commas")
		}
		rest = bytes.TrimLeft(rest, " ")
	}
}

func specifier(s []byte) (spec, rest []byte, ok bool) {
	if len(s) > 0 && s[0] == '"' {
		return quoted(s)
	}
	end := bytes.IndexByte(s, ',')
	if end < 0 {
		end = len(s)
	}
	spec = s[:end]
	if len(spec) == 0 || bytes.ContainsAny(spec, ` :"`) {
		return nil, nil, false
	}
	return spec, s[end:], true
}

func registryRange(rng []byte) bool {
	if bytes.HasPrefix(rng, []byte("npm:")) {
		return true
	}
	return !bytes.ContainsAny(rng, ":/") && !bytes.HasPrefix(rng, []byte("."))
}

func classicPair(s []byte) (key, value []byte, opens, ok bool) {
	key, rest, ok := classicWord(s, " :")
	if !ok {
		return nil, nil, false, false
	}
	switch {
	case string(rest) == ":":
		return key, nil, true, true
	case bytes.HasPrefix(rest, []byte(": ")):
		rest = rest[2:]
	case bytes.HasPrefix(rest, []byte(" ")):
		rest = rest[1:]
	default:
		return nil, nil, false, false
	}
	value, rest, ok = classicWord(rest, " ")
	if !ok || len(rest) > 0 {
		return nil, nil, false, false
	}
	return key, value, false, true
}

func classicWord(s []byte, stops string) (word, rest []byte, ok bool) {
	if len(s) > 0 && s[0] == '"' {
		return quoted(s)
	}
	end := bytes.IndexAny(s, stops)
	if end < 0 {
		end = len(s)
	}
	if end == 0 || bytes.IndexByte(s[:end], '"') >= 0 {
		return nil, nil, false
	}
	return s[:end], s[end:], true
}
