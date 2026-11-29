package version

import (
	"regexp"
	"strings"
	"unicode"
)

const (
	NPM  = "npm"
	PyPI = "pypi"
)

const maxSemver = 256

func Canon(ecosystem, v string) string {
	if ecosystem != PyPI {
		return v
	}
	v = trimPEP440(v)
	p, ok := parsePEP440(v)
	if !ok {
		if plainASCII(v) {
			return strings.ToLower(v)
		}
		return v
	}
	return p.String()
}

func trimPEP440(v string) string {
	return strings.TrimFunc(v, func(r rune) bool {
		return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
	})
}

func Compare(ecosystem, a, b string) (order int, ok bool) {
	switch ecosystem {
	case NPM:

		x, okX := parseSemver(a)
		y, okY := parseSemver(b)
		if !okX || !okY {
			return 0, false
		}
		return x.compare(y), true
	case PyPI:
		x, okX := parsePEP440(trimPEP440(a))
		y, okY := parsePEP440(trimPEP440(b))
		if !okX || !okY {
			return 0, false
		}
		return x.compare(y), true
	}
	return 0, false
}

func plainASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func digits(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

func compareDigits(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

type semver struct {
	major, minor, patch string

	pre []string
}

var semverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
	`(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`)

func parseSemver(v string) (semver, bool) {
	if len(v) > maxSemver {
		return semver{}, false
	}
	m := semverPattern.FindStringSubmatch(v)
	if m == nil {
		return semver{}, false
	}
	s := semver{major: m[1], minor: m[2], patch: m[3]}
	if m[4] != "" {
		s.pre = strings.Split(m[4], ".")
	}
	return s, true
}

func (a semver) compare(b semver) int {
	for _, pair := range [][2]string{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if c := compareDigits(pair[0], pair[1]); c != 0 {
			return c
		}
	}

	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := range min(len(a.pre), len(b.pre)) {
		if c := compareIdentifier(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}

	return len(a.pre) - len(b.pre)
}

func compareIdentifier(a, b string) int {
	numA, numB := allDigits(a), allDigits(b)
	switch {
	case numA && numB:
		return compareDigits(a, b)
	case numA:
		return -1
	case numB:
		return 1
	}
	return strings.Compare(a, b)
}

func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

type pep440 struct {
	epoch   string
	release []string

	preLetter, preNumber string

	hasPost, hasDev bool
	post, dev       string

	local string
}

var pep440Pattern = regexp.MustCompile(`^v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)` +
	`(?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?` +
	`(?P<post>-(?P<post_n1>[0-9]+)|[-_.]?(?:post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?)?` +
	`(?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?` +
	`(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

func parsePEP440(v string) (pep440, bool) {
	if !plainASCII(v) {
		return pep440{}, false
	}
	m := pep440Pattern.FindStringSubmatch(strings.ToLower(v))
	if m == nil {
		return pep440{}, false
	}
	part := func(name string) string { return m[pep440Pattern.SubexpIndex(name)] }

	p := pep440{epoch: digits(part("epoch"))}
	p.release = strings.Split(part("release"), ".")
	for i := range p.release {
		p.release[i] = digits(p.release[i])
	}

	for len(p.release) > 1 && p.release[len(p.release)-1] == "0" {
		p.release = p.release[:len(p.release)-1]
	}
	if letter := part("pre_l"); letter != "" {
		switch letter {
		case "alpha":
			letter = "a"
		case "beta":
			letter = "b"
		case "c", "pre", "preview":
			letter = "rc"
		}
		p.preLetter, p.preNumber = letter, digits(part("pre_n"))
	}
	if part("post") != "" {
		p.hasPost, p.post = true, digits(part("post_n1")+part("post_n2"))
	}
	if part("dev") != "" {
		p.hasDev, p.dev = true, digits(part("dev_n"))
	}
	if local := part("local"); local != "" {
		pieces := strings.FieldsFunc(local, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
		for i, piece := range pieces {
			if allDigits(piece) {
				pieces[i] = digits(piece)
			}
		}
		p.local = strings.Join(pieces, ".")
	}
	return p, true
}

func (p pep440) String() string {
	var b strings.Builder
	if p.epoch != "0" {
		b.WriteString(p.epoch)
		b.WriteByte('!')
	}
	b.WriteString(strings.Join(p.release, "."))
	if p.preLetter != "" {
		b.WriteString(p.preLetter)
		b.WriteString(p.preNumber)
	}
	if p.hasPost {
		b.WriteString(".post")
		b.WriteString(p.post)
	}
	if p.hasDev {
		b.WriteString(".dev")
		b.WriteString(p.dev)
	}
	if p.local != "" {
		b.WriteByte('+')
		b.WriteString(p.local)
	}
	return b.String()
}

func (a pep440) compare(b pep440) int {
	if c := compareDigits(a.epoch, b.epoch); c != 0 {
		return c
	}
	for i := range max(len(a.release), len(b.release)) {
		x, y := "0", "0"
		if i < len(a.release) {
			x = a.release[i]
		}
		if i < len(b.release) {
			y = b.release[i]
		}
		if c := compareDigits(x, y); c != 0 {
			return c
		}
	}
	if c := a.preRank() - b.preRank(); c != 0 {
		return c
	}
	if a.preLetter != "" {
		if c := compareDigits(a.preNumber, b.preNumber); c != 0 {
			return c
		}
	}

	if a.hasPost != b.hasPost {
		if b.hasPost {
			return -1
		}
		return 1
	}
	if a.hasPost {
		if c := compareDigits(a.post, b.post); c != 0 {
			return c
		}
	}

	if a.hasDev != b.hasDev {
		if a.hasDev {
			return -1
		}
		return 1
	}
	if a.hasDev {
		if c := compareDigits(a.dev, b.dev); c != 0 {
			return c
		}
	}
	return compareLocal(a.local, b.local)
}

func (p pep440) preRank() int {
	switch p.preLetter {
	case "a":
		return 1
	case "b":
		return 2
	case "rc":
		return 3
	}
	if p.hasDev && !p.hasPost {
		return 0
	}
	return 4
}

func compareLocal(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return -1
	case b == "":
		return 1
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range min(len(x), len(y)) {
		numX, numY := allDigits(x[i]), allDigits(y[i])
		switch {
		case numX && numY:
			if c := compareDigits(x[i], y[i]); c != 0 {
				return c
			}
		case numX:
			return 1
		case numY:
			return -1
		default:
			if c := strings.Compare(x[i], y[i]); c != 0 {
				return c
			}
		}
	}
	return len(x) - len(y)
}
