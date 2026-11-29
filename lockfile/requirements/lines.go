package requirements

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

func nextLine(s string) (line, rest string) {
	for i := range len(s) {
		switch s[i] {
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e:
			return s[:i], s[i+1:]
		case '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				return s[:i], s[i+2:]
			}
			return s[:i], s[i+1:]
		case 0xC2:
			if i+1 < len(s) && s[i+1] == 0x85 {
				return s[:i], s[i+2:]
			}
		case 0xE2:
			if i+2 < len(s) && s[i+1] == 0x80 && (s[i+2] == 0xA8 || s[i+2] == 0xA9) {
				return s[:i], s[i+3:]
			}
		}
	}
	return s, ""
}

func isSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

func trimSpace(s string) string {
	return strings.TrimFunc(s, isSpace)
}

func skipSpace(s string, i int) int {
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if !isSpace(r) {
			break
		}
		i += size
	}
	return i
}

func isComment(line string) bool {
	return strings.HasPrefix(strings.TrimLeftFunc(line, isSpace), "#")
}

func cutComment(line string) string {
	for i := range len(line) {
		if line[i] != '#' {
			continue
		}
		if i == 0 {
			return ""
		}
		if r, _ := utf8.DecodeLastRuneInString(line[:i]); isSpace(r) {
			return line[:i]
		}
	}
	return line
}

func splitArgs(line string) (args, options string) {
	for i := range len(line) {
		if line[i] != '-' {
			continue
		}
		if i == 0 {
			return "", line
		}
		if line[i-1] == ' ' {
			return line[:i-1], line[i:]
		}
	}
	return line, ""
}

func isURL(s string) bool {
	scheme, _, found := strings.Cut(s, ":")
	if !found {
		return false
	}
	for _, known := range [...]string{
		"http", "https", "file", "ftp",
		"git+http", "git+https", "git+ssh", "git+git", "git+file",
		"hg+file", "hg+http", "hg+https", "hg+ssh", "hg+static-http",
		"svn+ssh", "svn+http", "svn+https", "svn+svn", "svn+file",
		"bzr+http", "bzr+https", "bzr+ssh", "bzr+sftp", "bzr+ftp", "bzr+lp", "bzr+file",
	} {
		if equalFold(scheme, known) {
			return true
		}
	}
	return false
}

func isArchive(s string) bool {
	if strings.HasSuffix(s, "]") {
		open := strings.LastIndexByte(s, '[')
		if open > 0 && open < len(s)-2 && !strings.Contains(s[open+1:len(s)-1], "]") {
			s = s[:open]
		}
	}
	for _, ext := range [...]string{
		".whl", ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz",
		".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma",
	} {
		if len(s) >= len(ext) && equalFold(s[len(s)-len(ext):], ext) {
			return true
		}
	}
	return false
}

func looksLikePath(s string) bool {
	return strings.ContainsAny(s, `/\`) || strings.HasPrefix(s, ".")
}

func equalFold(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}
