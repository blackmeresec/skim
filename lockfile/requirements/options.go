package requirements

import "strings"

type lineOptions struct {
	count    int
	editable bool
	noIndex  bool
	index    string
	extras   []string
}

type shellWords struct {
	s string
	i int

	broken bool
}

func (w *shellWords) next() (string, bool) {
	s, i := w.s, w.i
	for i < len(s) && isShellBlank(s[i]) {
		i++
	}
	if i == len(s) {
		w.i = i
		return "", false
	}
	start := i
	for i < len(s) && !isShellBlank(s[i]) && s[i] != '\\' && s[i] != '\'' && s[i] != '"' {
		i++
	}
	if i == len(s) || isShellBlank(s[i]) {
		w.i = i
		return s[start:i], true
	}
	word := []byte(s[start:i])
	for ; i < len(s) && !isShellBlank(s[i]); i++ {
		switch c := s[i]; c {
		case '\\':
			i++
			if i == len(s) {
				w.broken = true
				return "", false
			}
			word = append(word, s[i])
		case '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				w.broken = true
				return "", false
			}
			word = append(word, s[i+1:i+1+end]...)
			i += end + 1
		case '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
					i++
				}
				word = append(word, s[i])
			}
			if i == len(s) {
				w.broken = true
				return "", false
			}
		default:
			word = append(word, c)
		}
	}
	w.i = i
	return string(word), true
}

func isShellBlank(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func parseOptions(s string) (lineOptions, bool) {
	var o lineOptions
	words := shellWords{s: s}
	for {
		word, more := words.next()
		if !more {
			return o, !words.broken
		}
		var name, value string
		hasValue := false
		switch {
		case word == "--":

			for more {
				_, more = words.next()
			}
			return o, !words.broken
		case strings.HasPrefix(word, "--"):
			var ok bool
			name, value, hasValue = strings.Cut(word, "=")
			if name, ok = longOption(name); !ok {
				return o, false
			}
		case len(word) > 1 && word[0] == '-':
			if name = shortOption(word[1]); name == "" {
				return o, false
			}
			if len(word) > 2 {
				value, hasValue = word[2:], true
			}
		default:
			continue
		}
		o.count++
		if !takesValue(name) {
			if hasValue {
				return o, false
			}
			o.noIndex = o.noIndex || name == "--no-index"
			continue
		}
		if !hasValue {
			if value, hasValue = words.next(); !hasValue {
				return o, false
			}
		}
		switch name {
		case "--index-url", "--pypi-url":
			o.index = value
		case "--extra-index-url":
			o.extras = append(o.extras, value)
		case "--editable":
			o.editable = true
		}
	}
}

func longOption(name string) (string, bool) {
	found, count := "", 0
	for _, known := range [...]string{
		"--index-url", "--pypi-url", "--extra-index-url", "--no-index",
		"--constraint", "--requirement", "--editable", "--find-links",
		"--no-binary", "--only-binary", "--prefer-binary",
		"--require-hashes", "--no-require-hashes", "--pre", "--all-releases", "--only-final",
		"--trusted-host", "--use-feature", "--hash", "--config-settings",
	} {
		if known == name {
			return known, true
		}
		if strings.HasPrefix(known, name) {
			found = known
			count++
		}
	}
	return found, count == 1
}

func shortOption(c byte) string {
	switch c {
	case 'i':
		return "--index-url"
	case 'c':
		return "--constraint"
	case 'r':
		return "--requirement"
	case 'e':
		return "--editable"
	case 'f':
		return "--find-links"
	case 'C':
		return "--config-settings"
	}
	return ""
}

func takesValue(name string) bool {
	switch name {
	case "--no-index", "--prefer-binary", "--require-hashes", "--no-require-hashes", "--pre":
		return false
	}
	return true
}
