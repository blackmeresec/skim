package lockfile

import (
	"errors"
	"net/url"
	"sort"
	"strings"
)

const (
	NPM  = "npm"
	PyPI = "pypi"
)

const (
	MaxFile = 64 << 20

	MaxPackages = 200_000

	MaxDepth = 200

	MaxField = 512
)

type From int

const (
	Public From = iota

	OtherRegistry

	NotRegistry
)

type Package struct {
	Ecosystem string

	Name string

	Version string

	From From

	Registry string

	Line int

	Where string
}

type Result struct {
	Packages []Package

	NotRegistry int

	Unpinned int

	Unread int

	Format string
}

var (
	ErrTooLarge = errors.New("the lockfile is larger than Skim reads")

	ErrNotThisFormat = errors.New("this is not a lockfile of that format")

	ErrMalformed = errors.New("the lockfile is malformed")
)

func Finish(packages []Package) []Package {
	sort.SliceStable(packages, func(i, j int) bool {
		a, b := packages[i], packages[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.From != b.From {
			return a.From < b.From
		}
		return a.Registry < b.Registry
	})
	out := packages[:0]
	for i, p := range packages {
		if i > 0 {
			q := out[len(out)-1]
			if p.Ecosystem == q.Ecosystem && p.Name == q.Name && p.Version == q.Version && p.From == q.From && p.Registry == q.Registry {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

func PlainField(s string) bool {
	if s == "" || len(s) > MaxField {
		return false
	}
	for i := range len(s) {
		if b := s[i]; b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func RegistryOf(ecosystem, address string) (From, string) {
	if address == "" {
		return Public, ""
	}
	lower := strings.ToLower(address)
	rest, ok := strings.CutPrefix(lower, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(lower, "http://")
	}
	if !ok {
		return NotRegistry, ""
	}
	host, _, _ := strings.Cut(rest, "/")

	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	if !PlainField(host) {
		return NotRegistry, ""
	}
	bare, _, _ := strings.Cut(host, ":")
	switch ecosystem {
	case NPM:
		if bare == "registry.npmjs.org" || bare == "registry.yarnpkg.com" {
			if _, _, readable := TarballIdentity(address); !readable {
				return NotRegistry, ""
			}
			return Public, ""
		}
	case PyPI:
		if bare == "pypi.org" || bare == "files.pythonhosted.org" || bare == "pypi.python.org" {
			return Public, ""
		}
	}
	return OtherRegistry, host
}

func TarballIdentity(address string) (name, version string, ok bool) {
	if len(address) > 4*MaxField {
		return "", "", false
	}
	rest, found := cutPrefixFold(address, "https://")
	if !found {
		if rest, found = cutPrefixFold(address, "http://"); !found {
			return "", "", false
		}
	}

	if cut := strings.IndexAny(rest, "#?"); cut >= 0 {
		rest = rest[:cut]
	}
	rest = strings.ReplaceAll(rest, `\`, "/")
	host, path, found := strings.Cut(rest, "/")
	if !found {
		return "", "", false
	}
	path, err := url.PathUnescape(path)
	if err != nil {
		return "", "", false
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." || part == ".." {
			return "", "", false
		}
	}

	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	host, _, _ = strings.Cut(host, ":")
	if strings.EqualFold(host, "npm.pkg.github.com") {
		name, version, ok = githubIdentity(path)
	} else {
		name, version, ok = archiveIdentity(path)
	}
	if !ok || !PlainField(name) || !PlainField(version) {
		return "", "", false
	}
	return name, version, true
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

func archiveIdentity(path string) (name, version string, ok bool) {
	at := strings.LastIndex(path, "/-/")
	if at < 0 {
		return "", "", false
	}
	before, file := path[:at], path[at+len("/-/"):]
	parts := strings.Split(before, "/")
	base := parts[len(parts)-1]
	name = base
	if len(parts) >= 2 && strings.HasPrefix(parts[len(parts)-2], "@") {
		scope := parts[len(parts)-2]
		name = scope + "/" + base

		file = strings.TrimPrefix(file, scope+"/")
	}
	stem, isArchive := strings.CutSuffix(file, ".tgz")
	if !isArchive || strings.Contains(file, "/") || strings.HasPrefix(base, "@") {
		return "", "", false
	}
	version, found := strings.CutPrefix(stem, base+"-")
	return name, version, found
}

func githubIdentity(path string) (name, version string, ok bool) {
	rest, found := strings.CutPrefix(path, "download/")
	if !found {
		return "", "", false
	}
	parts := strings.Split(rest, "/")
	if strings.HasPrefix(parts[0], "@") {
		if len(parts) != 4 {
			return "", "", false
		}
		return parts[0] + "/" + parts[1], parts[2], true
	}
	if len(parts) != 3 {
		return "", "", false
	}
	return parts[0], parts[1], true
}
