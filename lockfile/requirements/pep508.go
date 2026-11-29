package requirements

import (
	"strings"

	"blackmere.dev/skim/lockfile"
)

type requirement struct {
	name string

	url bool

	clauses string
}

func parseRequirement(s string) (requirement, bool) {
	var req requirement
	i := skipBlanks(s, 0)
	end, ok := identifier(s, i)
	if !ok {
		return req, false
	}
	req.name = s[i:end]
	i, ok = extras(s, skipBlanks(s, end))
	if !ok {
		return req, false
	}
	i = skipBlanks(s, i)
	if i < len(s) && s[i] == '@' {
		i = skipBlanks(s, i+1)
		end = i
		for end < len(s) && s[end] != ' ' && s[end] != '\t' {
			end++
		}
		req.url = end > i
		return req, req.url && skipBlanks(s, end) == len(s)
	}
	i, ok = req.readClauses(s, i)
	return req, ok && skipBlanks(s, i) == len(s)
}

func (req *requirement) readClauses(s string, i int) (int, bool) {
	paren := i < len(s) && s[i] == '('
	if paren {
		i++
	}
	i = skipBlanks(s, i)
	start, end := i, i
	for {
		next, ok := clause(s, i)
		if !ok {
			break
		}
		end = next
		i = skipBlanks(s, next)
		if i >= len(s) || s[i] != ',' {
			break
		}
		end = i + 1
		i = skipBlanks(s, i+1)
	}
	req.clauses = s[start:end]
	if paren {
		if i >= len(s) || s[i] != ')' {
			return i, false
		}
		i++
	}
	return i, true
}

func clause(s string, i int) (int, bool) {
	op := operator(s[i:])
	if op == "" {
		return i, false
	}
	start := skipSpace(s, i+len(op))
	if op == "===" {
		return start + arbitraryLen(s[start:]), true
	}
	n, ok := versionLen(s[start:], op)
	return start + n, ok
}

func operator(s string) string {
	for _, op := range [...]string{"===", "==", "~=", "!=", "<=", ">=", "<", ">"} {
		if strings.HasPrefix(s, op) {
			return op
		}
	}
	return ""
}

func arbitraryLen(s string) int {
	for i, r := range s {
		if isSpace(r) || r == ';' || r == ')' {
			return i
		}
	}
	return len(s)
}

func validName(name string) bool {
	if !lockfile.PlainField(name) || !isAlnum(name[0]) || !isAlnum(name[len(name)-1]) {
		return false
	}
	for i := range len(name) {
		if !isNameByte(name[i]) {
			return false
		}
	}
	return true
}

func identifier(s string, i int) (int, bool) {
	if i >= len(s) || !isAlnum(s[i]) {
		return i, false
	}
	end := i + 1
	for end < len(s) && isNameByte(s[end]) {
		end++
	}
	return end, isAlnum(s[end-1]) || s[end-1] == '_'
}

func extras(s string, i int) (int, bool) {
	if i >= len(s) || s[i] != '[' {
		return i, true
	}
	i = skipBlanks(s, i+1)
	if end, ok := identifier(s, i); ok {
		i = end
		for {
			i = skipBlanks(s, i)
			if i >= len(s) || s[i] != ',' {
				break
			}
			if i, ok = identifier(s, skipBlanks(s, i+1)); !ok {
				return i, false
			}
		}
	}
	if i >= len(s) || s[i] != ']' {
		return i, false
	}
	return i + 1, true
}

func versionLen(s, op string) (int, bool) {
	i := 0
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		i = 1
	}
	if j := digitsEnd(s, i); j > i && j < len(s) && s[j] == '!' {
		i = j + 1
	}
	j := digitsEnd(s, i)
	if j == i {
		return 0, false
	}
	i, numbers := j, 1
	for i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
		i = digitsEnd(s, i+1)
		numbers++
	}
	if op == "~=" && numbers < 2 {
		return 0, false
	}
	equality := op == "==" || op == "!="
	if equality && strings.HasPrefix(s[i:], ".*") {
		return i + 2, true
	}
	_, _, i = tag(s, i, "alpha", "beta", "preview", "pre", "a", "b", "c", "rc")
	if i+1 < len(s) && s[i] == '-' && isDigit(s[i+1]) {
		i = digitsEnd(s, i+1)
	} else {
		_, _, i = tag(s, i, "post", "rev", "r")
	}
	_, _, i = tag(s, i, "dev")
	if equality {
		i = localEnd(s, i)
	}
	return i, true
}

func tag(s string, i int, words ...string) (word, number string, end int) {
	j := i
	if j < len(s) && isSeparator(s[j]) {
		j++
	}
	for _, w := range words {
		if len(s)-j >= len(w) && equalFold(s[j:j+len(w)], w) {
			k := j + len(w)
			if k < len(s) && isSeparator(s[k]) {
				k++
			}
			end = digitsEnd(s, k)
			return w, s[k:end], end
		}
	}
	return "", "", i
}

func localEnd(s string, i int) int {
	if i >= len(s) || s[i] != '+' {
		return i
	}
	j := alnumEnd(s, i+1)
	if j == i+1 {
		return i
	}
	for j+1 < len(s) && isSeparator(s[j]) && isAlnum(s[j+1]) {
		j = alnumEnd(s, j+1)
	}
	return j
}

func skipBlanks(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func digitsEnd(s string, i int) int {
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}

func alnumEnd(s string, i int) int {
	for i < len(s) && isAlnum(s[i]) {
		i++
	}
	return i
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

func isAlnum(c byte) bool {
	return isDigit(c) || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func isNameByte(c byte) bool {
	return isAlnum(c) || c == '.' || c == '-' || c == '_'
}

func isSeparator(c byte) bool {
	return c == '-' || c == '_' || c == '.'
}
