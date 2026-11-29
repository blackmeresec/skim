package yarnlock

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"blackmere.dev/skim/lockfile"
)

type format int

const (
	neither format = iota
	classic
	berry
)

func Read(data []byte) (lockfile.Result, error) {
	if len(data) > lockfile.MaxFile {
		return lockfile.Result{}, fmt.Errorf("a yarn.lock of %d bytes: %w", len(data), lockfile.ErrTooLarge)
	}

	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	switch detect(data) {
	case classic:
		return readClassic(data)
	case berry:
		return readBerry(data)
	}
	return lockfile.Result{}, fmt.Errorf("neither a yarn 1 nor a yarn 2 or later yarn.lock: %w", lockfile.ErrNotThisFormat)
}

func detect(data []byte) format {
	lines := lineReader{rest: data}
	marked := false
	for {
		raw, ok := lines.next()
		if !ok {
			break
		}
		text := bytes.TrimLeft(raw, " ")
		if len(text) == 0 {
			continue
		}
		if text[0] != '#' {
			if string(raw) == "__metadata:" {
				return berry
			}
			break
		}
		if string(bytes.TrimSpace(text)) == "# yarn lockfile v1" {
			marked = true
		}
	}
	if marked {
		return classic
	}
	return neither
}

type lineReader struct {
	rest []byte
	num  int
}

func (r *lineReader) next() ([]byte, bool) {
	if len(r.rest) == 0 {
		return nil, false
	}
	raw := r.rest
	r.rest = nil
	if end := bytes.IndexByte(raw, '\n'); end >= 0 {
		raw, r.rest = raw[:end], raw[end+1:]
	}
	r.num++
	return bytes.TrimRight(raw, " \r"), true
}

type line struct {
	num    int
	indent int
	text   []byte
}

func (r *lineReader) content() (line, bool, error) {
	for {
		raw, ok := r.next()
		if !ok {
			return line{}, false, nil
		}
		text := bytes.TrimLeft(raw, " ")
		if len(text) == 0 || text[0] == '#' {
			continue
		}
		if bytes.IndexByte(raw, '\t') >= 0 {
			return line{}, false, malformed(r.num, "a tab, which yarn never writes")
		}
		indent := len(raw) - len(text)
		if indent%2 != 0 {
			return line{}, false, malformed(r.num, "an indentation that is not a multiple of two spaces")
		}
		return line{num: r.num, indent: indent, text: text}, true, nil
	}
}

func malformed(num int, why string) error {
	return fmt.Errorf("yarn.lock line %d: %s: %w", num, why, lockfile.ErrMalformed)
}

func quoted(s []byte) (value, rest []byte, ok bool) {
	if len(s) == 0 || s[0] != '"' {
		return nil, nil, false
	}
	escaped := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			escaped = true

			i++
		case '"':
			if !escaped {
				return s[1:i], s[i+1:], true
			}
			value, ok = unescape(s[1:i])
			return value, s[i+1:], ok
		}
	}
	return nil, nil, false
}

func unescape(s []byte) ([]byte, bool) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		i++
		if i == len(s) {
			return nil, false
		}
		switch s[i] {
		case '"', '\\', '/':
			out = append(out, s[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(s[i+1:])
			if !ok {
				return nil, false
			}
			out = utf8.AppendRune(out, r)
			i += 4
		default:
			return nil, false
		}
	}
	return out, true
}

func hex4(s []byte) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range s[:4] {
		var d byte
		switch {
		case '0' <= c && c <= '9':
			d = c - '0'
		case 'a' <= c && c <= 'f':
			d = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}

func splitName(s []byte) (name, rng []byte) {
	if len(s) == 0 {
		return s, nil
	}
	at := bytes.IndexByte(s[1:], '@')
	if at < 0 {
		return s, nil
	}
	return s[:at+1], s[at+2:]
}

type collector struct {
	packages    []lockfile.Package
	notRegistry int
	entries     int
}

func (c *collector) count() error {
	c.entries++
	if c.entries > lockfile.MaxPackages {
		return fmt.Errorf("a yarn.lock of more than %d entries: %w", lockfile.MaxPackages, lockfile.ErrTooLarge)
	}
	return nil
}

type named struct {
	name, version string
}

func (c *collector) addEach(from lockfile.From, host string, num int, each ...named) error {
	for i, n := range each {
		if n.name == "" || slices.Contains(each[:i], n) {
			continue
		}
		if err := c.add(n.name, n.version, from, host, num); err != nil {
			return err
		}
	}
	return nil
}

func (c *collector) add(name, version string, from lockfile.From, host string, num int) error {
	if !lockfile.PlainField(name) || !lockfile.PlainField(version) {
		return nil
	}

	if len(c.packages) == lockfile.MaxPackages {
		return fmt.Errorf("a yarn.lock of more than %d packages: %w", lockfile.MaxPackages, lockfile.ErrTooLarge)
	}
	c.packages = append(c.packages, lockfile.Package{
		Ecosystem: lockfile.NPM,
		Name:      name,
		Version:   version,
		From:      from,
		Registry:  strings.Clone(host),
		Line:      num,
	})
	return nil
}

func (c *collector) result(format string) lockfile.Result {
	return lockfile.Result{
		Packages:    lockfile.Finish(c.packages),
		NotRegistry: c.notRegistry,
		Format:      format,
	}
}
