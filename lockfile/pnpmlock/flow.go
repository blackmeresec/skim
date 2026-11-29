package pnpmlock

import (
	"unicode/utf8"

	"blackmere.dev/skim/lockfile"
)

type flowReader struct {
	src []byte
	pos int

	line int
}

func (f *flowReader) peek() byte {
	if f.pos < len(f.src) {
		return f.src[f.pos]
	}
	return 0
}

func (f *flowReader) space() {
	for f.pos < len(f.src) {
		switch f.src[f.pos] {
		case ' ', '\t':
			f.pos++
		case '#':
			if f.pos > 0 && !isBlank(f.src[f.pos-1]) {
				return
			}
			f.pos = len(f.src)
		default:
			return
		}
	}
}

func isBlank(b byte) bool {
	return b == ' ' || b == '\t'
}

func flowIndicator(b byte) bool {
	return b == ',' || b == '[' || b == ']' || b == '{' || b == '}'
}

func (f *flowReader) mapping(depth int, each func(key []byte) error) error {
	if depth > lockfile.MaxDepth {
		return tooDeep(f.line)
	}
	if f.peek() != '{' {
		return malformed(f.line, "a value where pnpm writes a map")
	}
	f.pos++
	for {
		f.space()
		switch f.peek() {
		case 0:
			return f.unclosed()
		case '}':
			f.pos++
			return nil
		case '{', '[':
			return malformed(f.line, "a collection used as a key")
		}
		key, err := f.scalar()
		if err != nil {
			return err
		}
		f.space()
		if f.peek() != ':' {
			return malformed(f.line, "a key with no value in a flow map")
		}
		f.pos++
		f.space()
		if err := each(key); err != nil {
			return err
		}
		closed, err := f.next('}')
		if err != nil || closed {
			return err
		}
	}
}

func (f *flowReader) sequence(depth int, each func() error) error {
	if depth > lockfile.MaxDepth {
		return tooDeep(f.line)
	}
	f.pos++
	for {
		f.space()
		switch f.peek() {
		case 0:
			return f.unclosed()
		case ']':
			f.pos++
			return nil
		}
		if err := each(); err != nil {
			return err
		}
		closed, err := f.next(']')
		if err != nil || closed {
			return err
		}
	}
}

func (f *flowReader) next(end byte) (bool, error) {
	f.space()
	switch f.peek() {
	case 0:
		return false, f.unclosed()
	case ',':
		f.pos++
		return false, nil
	case end:
		f.pos++
		return true, nil
	}
	return false, malformed(f.line, "something other than a comma after a value in a flow collection")
}

func (f *flowReader) unclosed() error {
	return malformed(f.line, "a flow collection that does not end on its line")
}

func (f *flowReader) skip(depth int) error {
	switch f.peek() {
	case '{':
		return f.mapping(depth+1, func([]byte) error { return f.skip(depth + 1) })
	case '[':
		return f.sequence(depth+1, func() error { return f.skip(depth + 1) })
	}
	_, err := f.scalar()
	return err
}

func (f *flowReader) scalarValue() ([]byte, error) {
	if c := f.peek(); c == '{' || c == '[' {
		return nil, malformed(f.line, "a collection where pnpm writes a single value")
	}
	return f.scalar()
}

func (f *flowReader) scalar() ([]byte, error) {
	rest := f.src[f.pos:]
	if len(rest) == 0 {
		return nil, nil
	}
	switch rest[0] {
	case '\'', '"':
		text, n, err := quoted(rest, f.line)
		f.pos += n
		return text, err
	case ',', ']', '}':
		return nil, nil
	}
	if err := plainStart(rest, true, f.line); err != nil {
		return nil, err
	}
	n := 0
	for n < len(rest) {
		b := rest[n]
		if flowIndicator(b) {
			break
		}
		if b == ':' && (n+1 == len(rest) || isBlank(rest[n+1]) || flowIndicator(rest[n+1])) {
			break
		}
		if b == '#' && n > 0 && isBlank(rest[n-1]) {
			break
		}
		n++
	}
	f.pos += n
	end := n
	for end > 0 && isBlank(rest[end-1]) {
		end--
	}
	return rest[:end], nil
}

func plainStart(s []byte, inFlow bool, line int) error {
	c := s[0]

	followed := len(s) > 1 && !isBlank(s[1]) && !(inFlow && flowIndicator(s[1]))
	switch c {
	case '&', '*':
		return malformed(line, "a YAML anchor or alias")
	case '!':
		return malformed(line, "a YAML tag")
	case '|', '>':
		return malformed(line, "a YAML block scalar")
	case '%', '@', '`':
		return malformed(line, "a character YAML reserves at the start of a value")
	case '?':
		if !followed {
			return malformed(line, "a YAML explicit key")
		}
	case '-':
		if !followed {
			return malformed(line, "a list item where a single value belongs")
		}
	case ':':
		if !followed {
			return malformed(line, "an empty key")
		}
	case ',', '[', ']', '{', '}', '#':
		return malformed(line, "a character YAML does not allow at the start of a value")
	}
	return nil
}

func quoted(s []byte, line int) (text []byte, n int, err error) {
	if s[0] == '\'' {
		return singleQuoted(s, line)
	}
	return doubleQuoted(s, line)
}

func singleQuoted(s []byte, line int) ([]byte, int, error) {
	var out []byte
	start := 1
	for i := 1; i < len(s); i++ {
		if s[i] != '\'' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '\'' {
			out = append(out, s[start:i+1]...)
			i++
			start = i + 1
			continue
		}
		if out == nil {
			return s[1:i], i + 1, nil
		}
		return append(out, s[start:i]...), i + 1, nil
	}
	return nil, 0, malformed(line, "a quoted value that does not end on its line")
}

func doubleQuoted(s []byte, line int) ([]byte, int, error) {
	var out []byte
	escaped := false
	start := 1
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			if !escaped {
				return s[1:i], i + 1, nil
			}
			return append(out, s[start:i]...), i + 1, nil
		case '\\':
			escaped = true
			out = append(out, s[start:i]...)
			r, n, ok := escape(s[i+1:])
			if !ok {
				return nil, 0, malformed(line, "an escape sequence YAML does not have")
			}
			out = utf8.AppendRune(out, r)
			i += n
			start = i + 1
		}
	}
	return nil, 0, malformed(line, "a quoted value that does not end on its line")
}

func escape(s []byte) (rune, int, bool) {
	if len(s) == 0 {
		return 0, 0, false
	}
	digits := 0
	switch s[0] {
	case '0':
		return 0, 1, true
	case 'a':
		return 7, 1, true
	case 'b':
		return 8, 1, true
	case 't':
		return 9, 1, true
	case 'n':
		return 10, 1, true
	case 'v':
		return 11, 1, true
	case 'f':
		return 12, 1, true
	case 'r':
		return 13, 1, true
	case 'e':
		return 27, 1, true
	case ' ', '"', '/', '\\':
		return rune(s[0]), 1, true
	case 'N':
		return 0x85, 1, true
	case '_':
		return 0xa0, 1, true
	case 'L':
		return 0x2028, 1, true
	case 'P':
		return 0x2029, 1, true
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	default:
		return 0, 0, false
	}
	if len(s) < 1+digits {
		return 0, 0, false
	}
	var r rune
	for _, b := range s[1 : 1+digits] {
		var v byte
		switch {
		case b >= '0' && b <= '9':
			v = b - '0'
		case b >= 'a' && b <= 'f':
			v = b - 'a' + 10
		case b >= 'A' && b <= 'F':
			v = b - 'A' + 10
		default:
			return 0, 0, false
		}
		r = r<<4 | rune(v)
	}
	return r, 1 + digits, true
}
