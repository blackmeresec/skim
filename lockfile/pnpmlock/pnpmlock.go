package pnpmlock

import (
	"bytes"
	"fmt"
	"strings"

	"blackmere.dev/skim/lockfile"
)

func Read(data []byte) (lockfile.Result, error) {
	if len(data) > lockfile.MaxFile {
		return lockfile.Result{}, fmt.Errorf("pnpm-lock.yaml of %d bytes: %w", len(data), lockfile.ErrTooLarge)
	}

	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	c := collector{notRegistry: map[string]struct{}{}}
	docs := documents(data)
	var version string
	for _, doc := range docs {
		v, err := readDocument(doc, &c)
		if err != nil {
			return lockfile.Result{}, err
		}
		version = v
	}
	format := "pnpm-lock.yaml, version " + version
	if len(docs) == 2 {
		format += ", with an env lockfile"
	}
	return lockfile.Result{
		Packages:    lockfile.Finish(c.packages),
		NotRegistry: len(c.notRegistry),
		Format:      format,
	}, nil
}

type document struct {
	body  []byte
	first int
}

func documents(data []byte) []document {
	first, rest, ok := bytes.Cut(data, []byte("\n"))
	if !ok || string(bytes.TrimSuffix(first, []byte("\r"))) != "---" {
		return []document{{body: data, first: 1}}
	}
	for num, off := 2, 0; off < len(rest); num++ {
		end := bytes.IndexByte(rest[off:], '\n')
		if end < 0 {
			break
		}
		if string(bytes.TrimSuffix(rest[off:off+end], []byte("\r"))) == "---" {
			return []document{
				{body: rest[:off], first: 2},
				{body: rest[off+end+1:], first: num + 1},
			}
		}
		off += end + 1
	}
	return []document{{body: rest, first: 2}}
}

func readDocument(doc document, c *collector) (string, error) {
	trimmed := bytes.TrimLeft(doc.body, " \t\r\n")
	if map13, found := bytes.CutPrefix(trimmed, []byte("{")); found &&
		bytes.HasPrefix(bytes.TrimLeft(map13, " \t\r\n"), []byte(`"lockfileVersion"`)) {
		return "", experimentalFormat()
	}
	return readBlockDocument(doc, c)
}

type keyStyle int

const (
	slashStyle keyStyle = iota

	slashAtStyle

	atStyle
)

func styleOf(version string) (keyStyle, error) {
	major, _, _ := strings.Cut(version, ".")
	switch major {
	case "5":
		return slashStyle, nil
	case "6":
		return slashAtStyle, nil
	case "9":
		return atStyle, nil
	case "13":
		return 0, experimentalFormat()
	}
	return 0, unknownVersion(version)
}

func experimentalFormat() error {
	return fmt.Errorf("pnpm-lock.yaml in lockfile format 13, pnpm's experimental format (lockfile.format: v13), which Skim does not read yet: %w", lockfile.ErrNotThisFormat)
}

func unknownVersion(version string) error {
	if lockfile.PlainField(version) {
		return fmt.Errorf("pnpm-lock.yaml with lockfileVersion %s, which is not a version Skim reads: %w", version, lockfile.ErrNotThisFormat)
	}
	return fmt.Errorf("pnpm-lock.yaml with a lockfileVersion Skim does not read: %w", lockfile.ErrNotThisFormat)
}

func malformed(line int, what string) error {
	return fmt.Errorf("pnpm-lock.yaml line %d: %s: %w", line, what, lockfile.ErrMalformed)
}

func tooDeep(line int) error {
	return fmt.Errorf("pnpm-lock.yaml line %d: nested more than %d deep: %w", line, lockfile.MaxDepth, lockfile.ErrTooLarge)
}

const (
	fieldTarball uint8 = 1 << iota
	fieldGitHosted
	fieldType
	fieldDirectory
	fieldRepo
	fieldCommit
	fieldPath
)

func sourceField(key []byte) uint8 {
	switch string(key) {
	case "tarball":
		return fieldTarball
	case "gitHosted":
		return fieldGitHosted
	case "type":
		return fieldType
	case "directory":
		return fieldDirectory
	case "repo":
		return fieldRepo
	case "commit":
		return fieldCommit
	case "path":
		return fieldPath
	}
	return 0
}

type resolution struct {
	tarball string

	elsewhere bool

	seen uint8
}

func (r *resolution) field(bit uint8, value []byte, line int) error {
	if r.seen&bit != 0 {
		return malformed(line, "a resolution that gives one field twice")
	}
	r.seen |= bit
	switch bit {
	case fieldTarball:
		r.tarball = string(value)
	case fieldGitHosted:

		if string(value) == "true" {
			r.elsewhere = true
		}
	default:
		r.elsewhere = true
	}
	return nil
}

type collector struct {
	packages []lockfile.Package

	notRegistry map[string]struct{}

	named int
}

func (c *collector) count(line int) error {
	c.named++
	if c.named > lockfile.MaxPackages {
		return fmt.Errorf("pnpm-lock.yaml line %d: more than %d packages: %w", line, lockfile.MaxPackages, lockfile.ErrTooLarge)
	}
	return nil
}

func (c *collector) link(name []byte, line int) error {
	if err := c.count(line); err != nil {
		return err
	}
	c.notRegistry["link "+string(name)] = struct{}{}
	return nil
}

func (c *collector) entry(style keyStyle, key []byte, line int, res resolution) error {
	if err := c.count(line); err != nil {
		return err
	}
	from, host := lockfile.Public, ""
	if res.tarball != "" {
		from, host = lockfile.RegistryOf(lockfile.NPM, res.tarball)
	}

	fetched := false
	if from != lockfile.NotRegistry {
		if name, version, ok := lockfile.TarballIdentity(res.tarball); ok {
			c.add(name, version, from, host, line)
			fetched = true
		}
	}

	if bytes.ContainsFunc(key, func(r rune) bool { return r < 0x20 || (r >= 0x7f && r < 0xa0) }) {
		return nil
	}
	name, version, prefix, ok := registryKey(style, key)
	if ok && !res.elsewhere {
		if res.tarball == "" {
			from, host = namedRegistry(prefix)
		}
		if from != lockfile.NotRegistry {
			if lockfile.PlainField(string(name)) {
				c.add(string(name), string(version), from, host, line)
			}
			return nil
		}
	}
	if !fetched {
		c.elsewhere(style, key)
	}
	return nil
}

func (c *collector) add(name, version string, from lockfile.From, host string, line int) {
	c.packages = append(c.packages, lockfile.Package{
		Ecosystem: lockfile.NPM,
		Name:      name,
		Version:   version,
		From:      from,
		Registry:  host,
		Line:      line,
	})
}

func registryKey(style keyStyle, key []byte) (name, version []byte, prefix string, ok bool) {
	name, version, ok = splitKey(style, key)
	if !ok || plainVersion(version) {
		return name, version, "", ok
	}
	p, v, found := bytes.Cut(version, []byte(":"))
	if style != atStyle || !found || !registryPrefix(p) || !plainVersion(v) {
		return nil, nil, "", false
	}
	return name, v, string(p), true
}

func (c *collector) elsewhere(style keyStyle, key []byte) {
	if style != slashStyle {
		key, _, _ = bytes.Cut(key, []byte("("))
	}
	c.notRegistry["package "+string(key)] = struct{}{}
}

func splitKey(style keyStyle, key []byte) (name, version []byte, ok bool) {
	if style != atStyle {
		var found bool
		if key, found = bytes.CutPrefix(key, []byte("/")); !found {
			return nil, nil, false
		}
	}
	var at int
	if style == slashStyle {
		at = nameEnd(key, '/')
	} else {
		at = nameEnd(key, '@')
	}
	if at <= 0 || at == len(key) {
		return nil, nil, false
	}
	name, version = key[:at], key[at+1:]
	if style == slashStyle {
		version, _, _ = bytes.Cut(version, []byte("_"))
	} else {
		version, _, _ = bytes.Cut(version, []byte("("))
	}
	return name, version, true
}

func nameEnd(key []byte, sep byte) int {
	start := 0
	if len(key) > 0 && key[0] == '@' {
		slash := bytes.IndexByte(key, '/')
		if slash < 0 {
			return -1
		}
		start = slash + 1
	}
	i := bytes.IndexByte(key[start:], sep)
	if i < 0 {
		return -1
	}
	return start + i
}

func plainVersion(v []byte) bool {
	if len(v) == 0 || len(v) > lockfile.MaxField || v[0] < '0' || v[0] > '9' {
		return false
	}
	for _, b := range v {
		switch {
		case b >= '0' && b <= '9', b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b == '.', b == '-', b == '+':
		default:
			return false
		}
	}
	return true
}

func registryPrefix(p []byte) bool {
	if len(p) == 0 || len(p) > 64 {
		return false
	}
	for _, b := range p {
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' && b != '_' {
			return false
		}
	}
	switch string(p) {
	case "file", "link", "workspace", "runtime", "git", "github", "gitlab", "bitbucket", "http", "https":
		return false
	}
	return true
}

func namedRegistry(prefix string) (lockfile.From, string) {
	switch prefix {
	case "", "npmjs":
		return lockfile.Public, ""
	case "gh":
		return lockfile.OtherRegistry, "npm.pkg.github.com"
	}
	return lockfile.OtherRegistry, prefix
}

func dependencyGroup(key []byte) bool {
	switch string(key) {
	case "dependencies", "devDependencies", "optionalDependencies":
		return true
	}
	return false
}

func isLink(version []byte) bool {
	return bytes.HasPrefix(version, []byte("link:"))
}
