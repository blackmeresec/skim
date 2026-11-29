package requirements

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"blackmere.dev/skim/lockfile"
)

func decode(data []byte) (string, error) {
	text, bom := bytes.CutPrefix(data, []byte("\xEF\xBB\xBF"))
	if !bom {
		for _, mark := range [...]string{"\x00\x00\xFE\xFF", "\xFF\xFE\x00\x00"} {
			if bytes.HasPrefix(data, []byte(mark)) {
				return "", fmt.Errorf("a requirements file in UTF-32; Skim reads UTF-8 and UTF-16: %w", lockfile.ErrMalformed)
			}
		}
		if rest, ok := bytes.CutPrefix(data, []byte("\xFE\xFF")); ok {
			return decodeUTF16(rest, binary.BigEndian)
		}
		if rest, ok := bytes.CutPrefix(data, []byte("\xFF\xFE")); ok {
			return decodeUTF16(rest, binary.LittleEndian)
		}
		if name, ok := declaredEncoding(data); ok && !isUTF8(name) {
			return "", fmt.Errorf("a requirements file that names an encoding other than UTF-8: %w", lockfile.ErrMalformed)
		}
	}
	if utf8.Valid(text) {
		return string(text), nil
	}
	if bytes.IndexByte(text, 0) >= 0 {
		return "", fmt.Errorf("binary data: %w", lockfile.ErrNotThisFormat)
	}
	return "", fmt.Errorf("a requirements file that is not UTF-8: %w", lockfile.ErrMalformed)
}

func decodeUTF16(data []byte, order binary.ByteOrder) (string, error) {
	if len(data)%2 != 0 {
		return "", fmt.Errorf("a requirements file that says it is UTF-16 and has an odd number of bytes: %w", lockfile.ErrMalformed)
	}
	text := make([]byte, 0, len(data))
	for i := 0; i < len(data); i += 2 {
		r := rune(order.Uint16(data[i:]))
		if utf16.IsSurrogate(r) {
			if i+4 > len(data) {
				return "", fmt.Errorf("a requirements file that says it is UTF-16 and ends in half a pair: %w", lockfile.ErrMalformed)
			}
			i += 2
			if r = utf16.DecodeRune(r, rune(order.Uint16(data[i:]))); r == utf8.RuneError {
				return "", fmt.Errorf("a requirements file that says it is UTF-16 and holds a lone surrogate: %w", lockfile.ErrMalformed)
			}
		}
		text = utf8.AppendRune(text, r)
	}
	return string(text), nil
}

func declaredEncoding(data []byte) (string, bool) {
	for range 2 {
		line, rest, _ := bytes.Cut(data, []byte("\n"))
		if bytes.HasPrefix(line, []byte("#")) {
			if name, ok := codingName(line); ok {
				return name, true
			}
		}
		data = rest
	}
	return "", false
}

func codingName(line []byte) (string, bool) {
	for {
		at := bytes.Index(line, []byte("coding"))
		if at < 0 {
			return "", false
		}
		rest := line[at+len("coding"):]
		line = line[at+1:]
		if len(rest) == 0 || (rest[0] != ':' && rest[0] != '=') {
			continue
		}
		rest = bytes.TrimLeft(rest[1:], " \t\n\r\f\v")
		end := 0
		for end < len(rest) && (isNameByte(rest[end]) || rest[end] == '.') {
			end++
		}
		if end > 0 {
			return string(rest[:end]), true
		}
	}
}

func isUTF8(name string) bool {
	bare := strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == '_' || r == '.':
			return -1
		case 'A' <= r && r <= 'Z':
			return r + 'a' - 'A'
		}
		return r
	}, name)
	switch bare {
	case "utf8", "utf8sig", "u8", "utf", "cp65001", "ascii", "usascii":
		return true
	}
	return false
}
