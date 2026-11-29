package yarnlock

import (
	"bytes"
	"fmt"
	"net/url"
	"strconv"

	"blackmere.dev/skim/lockfile"
)

const (
	oldestBerry = 4
	newestBerry = 10
)

type berryEntry struct {
	num           int
	version       []byte
	resolution    []byte
	hasVersion    bool
	hasResolution bool
}

type berryReader struct {
	collector
	meta        bool
	metaNum     int
	metaVersion []byte
	format      string
	entry       *berryEntry
	deepest     int
}

func readBerry(data []byte) (lockfile.Result, error) {
	lines := lineReader{rest: data}

	first, _, err := lines.content()
	if err != nil {
		return lockfile.Result{}, err
	}
	r := berryReader{meta: true, metaNum: first.num, deepest: 2}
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
	return r.result(r.format), nil
}

func (r *berryReader) line(l line) error {
	if l.indent > r.deepest {
		return malformed(l.num, "an indentation deeper than the line above allows")
	}
	key, value, opens, ok := berryPair(l.text)
	if !ok {
		return malformed(l.num, "a line that is not the YAML yarn writes")
	}
	r.deepest = l.indent
	if opens {
		r.deepest += 2
	}
	switch {
	case l.indent == 0:
		return r.header(l, opens)
	case l.indent == 2 && !opens:
		return r.field(l, key, value)
	}
	return nil
}

func (r *berryReader) header(l line, opens bool) error {
	if !opens {
		return malformed(l.num, "an entry with a value in place of fields")
	}
	if err := r.finish(); err != nil {
		return err
	}
	if err := r.count(); err != nil {
		return err
	}
	r.entry = &berryEntry{num: l.num}
	return nil
}

func (r *berryReader) field(l line, key, value []byte) error {
	if r.meta {
		if string(key) != "version" {
			return nil
		}
		if r.metaVersion != nil {
			return malformed(l.num, "a second version in __metadata")
		}
		r.metaVersion = value
		return nil
	}
	e := r.entry
	switch string(key) {
	case "version":
		if e.hasVersion {
			return malformed(l.num, "a second version in one entry")
		}
		e.version, e.hasVersion = value, true
	case "resolution":
		if e.hasResolution {
			return malformed(l.num, "a second resolution in one entry")
		}
		e.resolution, e.hasResolution = value, true
	}
	return nil
}

func (r *berryReader) finish() error {
	if r.meta {
		r.meta = false
		return r.readMeta()
	}
	e := r.entry
	if e == nil {
		return nil
	}
	r.entry = nil
	return r.file(e)
}

func (r *berryReader) readMeta() error {
	if r.metaVersion == nil {
		return malformed(r.metaNum, "__metadata with no version")
	}
	version, err := strconv.Atoi(string(r.metaVersion))
	if err != nil {
		return malformed(r.metaNum, "a version in __metadata that is not a number")
	}
	if version < oldestBerry || version > newestBerry {
		return fmt.Errorf("a yarn.lock of format version %d, and Skim reads versions %d to %d: %w",
			version, oldestBerry, newestBerry, lockfile.ErrNotThisFormat)
	}
	r.format = fmt.Sprintf("yarn.lock, version %d (yarn berry)", version)
	return nil
}

func (r *berryReader) file(e *berryEntry) error {
	if !e.hasVersion {
		return malformed(e.num, "an entry with no version")
	}
	if !e.hasResolution {
		return malformed(e.num, "an entry with no resolution")
	}

	name, reference := splitName(e.resolution)
	if string(reference) == "workspace:." {
		return nil
	}

	reference, parameters, _ := bytes.Cut(reference, []byte("::"))
	archive := ""
	if len(parameters) > 0 {
		values, err := url.ParseQuery(string(parameters))
		if err != nil {
			return malformed(e.num, "a resolution with parameters that do not read")
		}
		archive = values.Get("__archiveUrl")
	}
	exact, isNPM := bytes.CutPrefix(reference, []byte("npm:"))
	if !isNPM && archive == "" && (bytes.HasPrefix(reference, []byte("https://")) || bytes.HasPrefix(reference, []byte("http://"))) {
		archive = string(reference)
	}
	from, host := lockfile.RegistryOf(lockfile.NPM, archive)
	var fetched named
	if archiveName, archiveVersion, ok := lockfile.TarballIdentity(archive); ok {
		fetched = named{name: archiveName, version: archiveVersion}
	}
	switch {
	case from == lockfile.NotRegistry, !isNPM && fetched.name == "":
		r.notRegistry++
		return nil
	case !isNPM:

		return r.addEach(from, host, e.num, fetched)
	}
	stated := named{name: string(name), version: string(e.version)}
	resolved := named{name: stated.name, version: string(exact)}
	return r.addEach(from, host, e.num, stated, resolved, fetched)
}

func berryPair(s []byte) (key, value []byte, opens, ok bool) {
	var rest []byte
	if len(s) > 0 && s[0] == '"' {
		key, rest, ok = quoted(s)
		if !ok {
			return nil, nil, false, false
		}
	} else {
		end := bytes.Index(s, []byte(": "))
		if end < 0 {
			end = len(s) - 1
		}
		if end < 0 || !plain(s[:end]) {
			return nil, nil, false, false
		}
		key, rest = s[:end], s[end:]
	}
	if string(rest) == ":" {
		return key, nil, true, true
	}
	rest, ok = bytes.CutPrefix(rest, []byte(": "))
	if !ok {
		return nil, nil, false, false
	}
	rest = bytes.TrimLeft(rest, " ")
	if len(rest) > 0 && rest[0] == '"' {
		value, rest, ok = quoted(rest)
		if !ok || len(rest) > 0 {
			return nil, nil, false, false
		}
		return key, value, false, true
	}
	if !plain(rest) {
		return nil, nil, false, false
	}
	return key, rest, false, true
}

func plain(s []byte) bool {
	if len(s) == 0 {
		return false
	}
	switch s[0] {
	case '&', '*', '!', '[', ']', '{', '}', '|', '>', '\'', '"', '%', '#', ',', '@', '`':
		return false
	case '-', '?', ':':
		if len(s) == 1 || s[1] == ' ' {
			return false
		}
	}
	return !bytes.Contains(s, []byte(": ")) && !bytes.Contains(s, []byte(" #")) && s[len(s)-1] != ':'
}
