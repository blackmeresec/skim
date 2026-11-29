package npmlock

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"

	"blackmere.dev/skim/lockfile"
)

func Read(data []byte) (lockfile.Result, error) {
	if len(data) > lockfile.MaxFile {
		return lockfile.Result{}, fmt.Errorf("package-lock.json of %d bytes, over %d: %w",
			len(data), lockfile.MaxFile, lockfile.ErrTooLarge)
	}

	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	top, err := readTop(data)
	if err != nil {
		return lockfile.Result{}, err
	}
	if top.version == "" {
		return lockfile.Result{}, fmt.Errorf("not a package-lock.json: it has no lockfileVersion: %w", lockfile.ErrNotThisFormat)
	}
	version, whole := versionOf(top.version)
	format := describe(version, whole)
	if top.packages < 0 {
		switch {
		case !whole || version < 1 || version > 3:

			return lockfile.Result{}, fmt.Errorf("%s, with no packages: %w", format, lockfile.ErrNotThisFormat)
		case version == 3 && top.dependencies < 0:
			return lockfile.Result{}, fmt.Errorf("%s, with neither packages nor dependencies: %w", format, lockfile.ErrMalformed)
		}
	}
	t := newTally()
	if top.packages >= 0 {
		if err := readPackages(data, top.packages, t); err != nil {
			return lockfile.Result{}, err
		}
	}
	if top.dependencies >= 0 {
		if err := readTree(data, top.dependencies, t); err != nil {
			return lockfile.Result{}, err
		}
	}
	packages := lockfile.Finish(t.packages)
	notRegistry := t.notRegistry()
	if len(packages)+notRegistry > lockfile.MaxPackages {
		return lockfile.Result{}, fmt.Errorf("package-lock.json names more than %d packages: %w",
			lockfile.MaxPackages, lockfile.ErrTooLarge)
	}
	return lockfile.Result{Packages: packages, NotRegistry: notRegistry, Format: format}, nil
}

func versionOf(n json.Number) (version int, whole bool) {
	v, err := strconv.Atoi(string(n))
	return v, err == nil
}

func describe(version int, whole bool) string {
	if !whole {
		return "package-lock.json, of a version that is not a whole number"
	}
	return fmt.Sprintf("package-lock.json, version %d", version)
}

type top struct {
	version json.Number

	packages     int
	dependencies int
}

func readTop(data []byte) (top, error) {
	t := top{packages: -1, dependencies: -1}
	w := newWalker(data, 0)

	if tok, err := w.token(); err != nil || tok != json.Delim('{') {
		return t, fmt.Errorf("not a package-lock.json: it is not a JSON object: %w", lockfile.ErrNotThisFormat)
	}
	err := w.object(func(key string) error {
		switch key {
		case "lockfileVersion":
			return readNumber(w, &t.version)
		case "packages":
			return locate(w, &t.packages)
		case "dependencies":
			return locate(w, &t.dependencies)
		}
		return w.skipValue()
	})
	if err != nil {
		return t, err
	}
	if _, err := w.dec.Token(); err != io.EOF {
		return t, w.malformed("there is more after the end of the lockfile")
	}
	return t, nil
}

func readNumber(w *walker, n *json.Number) error {
	tok, err := w.token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case json.Number:
		*n = v
		return nil
	case nil:
		return nil
	}
	return w.malformed("lockfileVersion is not a number")
}

func locate(w *walker, at *int) error {
	ok, err := w.open()
	if err != nil || !ok {
		return err
	}
	*at = w.offset() - 1
	return w.skip(json.Delim('{'))
}

type budget int

func (b *budget) spend() error {
	*b++
	if *b > lockfile.MaxPackages {
		return fmt.Errorf("package-lock.json names more than %d packages: %w",
			lockfile.MaxPackages, lockfile.ErrTooLarge)
	}
	return nil
}

type tally struct {
	packages []lockfile.Package

	elsewhere map[string]bool

	folders map[string]bool
	linked  map[string]bool
}

func newTally() *tally {
	return &tally{
		elsewhere: make(map[string]bool),
		folders:   make(map[string]bool),
		linked:    make(map[string]bool),
	}
}

func (t *tally) notRegistry() int {
	n := len(t.elsewhere)
	for folder := range t.folders {
		if !t.linked[folder] {
			n++
		}
	}
	return n
}

func (t *tally) notFromRegistry(name, address string) {
	t.elsewhere[name+"\x00"+strings.TrimPrefix(address, "file:")] = true
}

func (t *tally) add(name, version, resolved string, line int) {
	name, version = unalias(name, version)
	from, host := lockfile.RegistryOf(lockfile.NPM, resolved)
	if from == lockfile.NotRegistry {
		t.notFromRegistry(name, resolved)
		return
	}

	fetchedName, fetchedVersion, named := lockfile.TarballIdentity(resolved)
	if named {
		t.keep(fetchedName, fetchedVersion, from, host, line)
	}
	switch {
	case !isAddress(version):
		t.keep(name, version, from, host, line)
	case !named:
		t.notFromRegistry(name, version)
	}
}

func (t *tally) keep(name, version string, from lockfile.From, host string, line int) {
	if !lockfile.PlainField(name) || !lockfile.PlainField(version) {
		return
	}
	t.packages = append(t.packages, lockfile.Package{
		Ecosystem: lockfile.NPM,
		Name:      name,
		Version:   version,
		From:      from,
		Registry:  host,
		Line:      line,
	})
}

func unalias(name, version string) (string, string) {
	rest, ok := strings.CutPrefix(version, "npm:")
	if !ok {
		return name, version
	}

	at := strings.LastIndexByte(rest, '@')
	if at <= 0 {
		return rest, ""
	}
	return rest[:at], rest[at+1:]
}

func isAddress(version string) bool {
	return strings.ContainsAny(version, ":/")
}

type entry struct {
	name, version, resolved string
	link                    bool
}

func readPackages(data []byte, start int, t *tally) error {
	w := newWalker(data, start)
	if _, err := w.token(); err != nil {
		return err
	}
	var read budget
	return w.object(func(key string) error {
		if err := read.spend(); err != nil {
			return err
		}
		line := w.lineNow()
		ok, err := w.open()
		if err != nil || !ok {
			return err
		}
		e, err := readEntry(w)
		if err != nil {
			return err
		}
		folder, name, installed := placeOf(key)
		switch {
		case key == "":

		case !installed:
			t.folders[folder] = true
		case e.link:

			t.notFromRegistry(name, e.resolved)
			t.linked[clean(e.resolved)] = true
		default:

			if e.name != "" {
				name = e.name
			}
			t.add(name, e.version, e.resolved, line)
		}
		return nil
	})
}

func clean(key string) string {
	return path.Clean(strings.ReplaceAll(key, `\`, "/"))
}

func placeOf(key string) (folder, name string, installed bool) {
	folder = clean(key)
	if !strings.HasPrefix(folder, "node_modules/") && !strings.Contains(folder, "/node_modules/") {
		return folder, "", false
	}
	dir, base := path.Split(folder)
	if scope := path.Base(dir); strings.HasPrefix(scope, "@") {
		return folder, scope + "/" + base, true
	}
	return folder, base, true
}

func readEntry(w *walker) (entry, error) {
	var e entry
	err := w.object(func(key string) error {
		var err error
		switch key {
		case "name":
			e.name, err = w.text()
		case "version":
			e.version, err = w.text()
		case "resolved":
			e.resolved, err = w.text()
		case "link":
			e.link, err = w.flag()
		default:
			err = w.skipValue()
		}
		return err
	})
	return e, err
}

func readTree(data []byte, start int, t *tally) error {
	w := newWalker(data, start)
	if _, err := w.token(); err != nil {
		return err
	}
	var read budget
	return readLevel(w, t, &read)
}

func readLevel(w *walker, t *tally, read *budget) error {
	return w.object(func(name string) error {
		if err := read.spend(); err != nil {
			return err
		}
		line := w.lineNow()
		ok, err := w.open()
		if err != nil || !ok {
			return err
		}
		var version, resolved string
		err = w.object(func(key string) error {
			var err error
			switch key {
			case "version":
				version, err = w.text()
			case "resolved":
				resolved, err = w.text()
			case "dependencies":
				var nested bool
				if nested, err = w.open(); nested {
					err = readLevel(w, t, read)
				}
			default:
				err = w.skipValue()
			}
			return err
		})
		if err != nil {
			return err
		}
		t.add(name, version, resolved, line)
		return nil
	})
}
