package indexcopy

import "strings"

func CanonName(ecosystem, name string) string {
	if ecosystem != PyPI {
		return name
	}
	var b strings.Builder
	b.Grow(len(name))
	run := false
	for i := range len(name) {
		c := name[i]
		switch {
		case c == '-' || c == '_' || c == '.':
			run = true
			continue
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}

		if run {
			b.WriteByte('-')
		}
		run = false
		b.WriteByte(c)
	}
	if run {
		b.WriteByte('-')
	}
	return b.String()
}
