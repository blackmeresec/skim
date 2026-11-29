package requirements

import (
	"bytes"
	"strings"
)

func pin(clauses string) (string, bool) {
	version, found := "", false
	for part := range strings.SplitSeq(clauses, ",") {
		part = trimSpace(part)
		op := operator(part)
		v := trimSpace(part[len(op):])
		if op != "===" && (op != "==" || strings.HasSuffix(v, ".*")) {
			continue
		}
		if !found {
			version, found = v, true
		} else if v != version && canonical(v) != canonical(version) {
			return "", false
		}
	}
	return version, found
}

func canonical(v string) string {
	s := strings.ToLower(v)
	if n, ok := versionLen(s, "=="); !ok || n != len(s) || strings.HasSuffix(s, ".*") {
		return s
	}
	s = strings.TrimPrefix(s, "v")
	out := make([]byte, 0, len(s)+8)
	i := 0
	if j := digitsEnd(s, 0); j < len(s) && s[j] == '!' {
		if epoch := noLeadingZeros(s[:j]); epoch != "0" {
			out = append(append(out, epoch...), '!')
		}
		i = j + 1
	}
	release := len(out)
	for {
		j := digitsEnd(s, i)
		out = append(out, noLeadingZeros(s[i:j])...)
		if i = j; i+1 >= len(s) || s[i] != '.' || !isDigit(s[i+1]) {
			break
		}
		out = append(out, '.')
		i++
	}

	for bytes.HasSuffix(out[release:], []byte(".0")) {
		out = out[:len(out)-2]
	}
	if word, number, end := tag(s, i, "alpha", "beta", "preview", "pre", "a", "b", "c", "rc"); word != "" {
		out = append(append(out, preRelease(word)...), noLeadingZeros(number)...)
		i = end
	}
	if i+1 < len(s) && s[i] == '-' && isDigit(s[i+1]) {
		end := digitsEnd(s, i+1)
		out = append(append(out, ".post"...), noLeadingZeros(s[i+1:end])...)
		i = end
	} else if word, number, end := tag(s, i, "post", "rev", "r"); word != "" {
		out = append(append(out, ".post"...), noLeadingZeros(number)...)
		i = end
	}
	if word, number, end := tag(s, i, "dev"); word != "" {
		out = append(append(out, ".dev"...), noLeadingZeros(number)...)
		i = end
	}
	if i < len(s) && s[i] == '+' {
		out = append(out, '+')
		label := s[i+1:]
		for k := 0; k < len(label); {
			end := alnumEnd(label, k)
			part := label[k:end]
			if digitsEnd(part, 0) == len(part) {
				part = noLeadingZeros(part)
			}
			if k > 0 {
				out = append(out, '.')
			}
			out = append(out, part...)
			k = end + 1
		}
	}
	return string(out)
}

func noLeadingZeros(digits string) string {
	if trimmed := strings.TrimLeft(digits, "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

func preRelease(word string) string {
	switch word {
	case "alpha", "a":
		return "a"
	case "beta", "b":
		return "b"
	}
	return "rc"
}
