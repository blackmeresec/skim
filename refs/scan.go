package refs

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/lockfile/requirements"
)

var npmName = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)

var npmExact = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

func npmSpec(spec string) (name, version string, ok bool) {
	spec = strings.TrimPrefix(spec, "/")
	if end := strings.IndexAny(spec, "?#"); end >= 0 {
		spec = spec[:end]
	}
	parts := strings.SplitN(spec, "/", 3)
	first := parts[0]
	if strings.HasPrefix(first, "@") {
		if len(parts) < 2 {
			return "", "", false
		}
		first = parts[0] + "/" + parts[1]
	}
	at := strings.LastIndexByte(first, '@')
	if at > 0 {
		name, version = first[:at], first[at+1:]
	} else {
		name = first
	}
	if !npmName.MatchString(name) {
		return "", "", false
	}
	return name, version, true
}

func (r *reader) npm(name, version string, from lockfile.From, registry string, line int) {
	if !npmExact.MatchString(version) {
		r.addUnpinned()
		return
	}
	r.add(lockfile.NPM, name, strings.TrimPrefix(version, "v"), from, registry, line)
}

func (r *reader) specifiers(line string, n int) {
	for rest := line; ; {
		i := strings.Index(rest, "npm:")
		if i < 0 {
			return
		}
		quoted := i > 0 && strings.ContainsRune("\"'`", rune(rest[i-1]))
		spec := rest[i+len("npm:"):]
		rest = spec
		if !quoted {
			continue
		}
		if end := strings.IndexAny(spec, "\"'` "); end >= 0 {
			spec = spec[:end]
		}
		if name, version, ok := npmSpec(spec); ok {
			r.npm(name, version, lockfile.Public, "", n)
		}
	}
}

var cdns = []struct {
	prefix string
	esm    bool
	sky    bool
}{
	{prefix: "esm.sh/", esm: true},
	{prefix: "cdn.esm.sh/", esm: true},
	{prefix: "cdn.jsdelivr.net/npm/"},
	{prefix: "fastly.jsdelivr.net/npm/"},
	{prefix: "gcore.jsdelivr.net/npm/"},
	{prefix: "esm.run/"},
	{prefix: "unpkg.com/"},
	{prefix: "cdn.skypack.dev/", sky: true},
	{prefix: "ga.jspm.io/npm:"},
	{prefix: "jspm.dev/npm:"},
	{prefix: "jspm.dev/"},
}

var esmBuild = regexp.MustCompile(`^(v[0-9]+|stable)/`)

var skypackFixed = regexp.MustCompile(`^-/((?:@[^/@]+/)?[^/@]+)@v([^/]+)-[A-Za-z0-9]{20}(/|$)`)

func (r *reader) cdn(line string, n int) {
	for rest := line; ; {
		i := strings.Index(rest, "://")
		if i < 0 {
			return
		}
		scheme := strings.ToLower(rest[max(0, i-5):i])
		rest = rest[i+3:]
		if !strings.HasSuffix(scheme, "http") && !strings.HasSuffix(scheme, "https") {
			continue
		}
		address := rest
		if end := strings.IndexAny(address, " \t\"'`)<>,;"); end >= 0 {
			address = address[:end]
		}
		for _, c := range cdns {
			path, found := cutPrefixFold(address, c.prefix)
			if !found {
				continue
			}
			switch {
			case c.esm:
				path = esmBuild.ReplaceAllString(path, "")
				if strings.HasPrefix(path, "gh/") || strings.HasPrefix(path, "jsr/") || strings.HasPrefix(path, "pr/") {
					break
				}
				r.cdnPackage(strings.TrimPrefix(path, "*"), n)
			case c.sky && strings.HasPrefix(path, "-/"):
				if m := skypackFixed.FindStringSubmatch(path); m != nil && npmName.MatchString(m[1]) {
					r.npm(m[1], m[2], lockfile.Public, "", n)
				}
			default:
				r.cdnPackage(path, n)
			}
			break
		}
	}
}

func (r *reader) cdnPackage(path string, n int) {
	if name, version, ok := npmSpec(path); ok {
		r.npm(name, version, lockfile.Public, "", n)
	}
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}

func (r *reader) pep723(data []byte) {
	var block []string
	start := 0
	inBlock := false
	r.lines(data, func(line string, n int) {
		switch {
		case !inBlock && line == "# /// script":
			inBlock, start, block = true, n, block[:0]
		case inBlock && line == "# ///":
			inBlock = false
			r.dependencies(block, start+1)
		case inBlock && (line == "#" || strings.HasPrefix(line, "# ")):
			block = append(block, strings.TrimPrefix(strings.TrimPrefix(line, "#"), " "))
		case inBlock:
			inBlock = false
		}
	})
}

func (r *reader) dependencies(block []string, first int) {
	inArray := false
	for i, line := range block {
		text := line
		if !inArray {
			if strings.HasPrefix(strings.TrimSpace(line), "[") {
				return
			}
			key, value, found := strings.Cut(line, "=")
			if !found || strings.TrimSpace(key) != "dependencies" {
				continue
			}
			text = strings.TrimSpace(value)
			if !strings.HasPrefix(text, "[") {
				continue
			}
			text = text[1:]
			inArray = true
		}
		for _, s := range tomlStrings(text) {
			r.pypi(s, lockfile.Public, "", first+i)
		}
		if closesArray(text) {
			inArray = false
		}
	}
}

func tomlStrings(line string) []string {
	var out []string
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '#':
			return out
		case '\'':
			end := strings.IndexByte(line[i+1:], '\'')
			if end < 0 {
				return out
			}
			out = append(out, line[i+1:i+1+end])
			i += end + 1
		case '"':
			var b strings.Builder
			j := i + 1
			for ; j < len(line) && line[j] != '"'; j++ {
				if line[j] == '\\' && j+1 < len(line) {
					j++
				}
				b.WriteByte(line[j])
			}
			if j >= len(line) {
				return out
			}
			out = append(out, b.String())
			i = j
		}
	}
	return out
}

func closesArray(line string) bool {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == '\\' && quote == '"':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote == 0 && c == '#':
			return false
		case quote == 0 && c == ']':
			return true
		}
	}
	return false
}

func (r *reader) pypi(requirement string, from lockfile.From, registry string, line int) {
	requirement = strings.TrimSpace(requirement)
	switch {
	case requirement == "":
		return
	case unresolved(requirement):
		r.addUnpinned()
		return
	case strings.HasPrefix(requirement, "-"):
		return
	case pathLike(requirement):
		r.addNotRegistry()
		return
	}
	result, err := requirements.Read([]byte(requirement + "\n"))
	if err != nil {
		r.addUnpinned()
		return
	}
	for _, p := range result.Packages {
		if from == lockfile.Public {
			from, registry = p.From, p.Registry
		}
		r.add(lockfile.PyPI, p.Name, p.Version, from, registry, line)
	}
	for range result.Unpinned {
		r.addUnpinned()
	}
	for range result.NotRegistry {
		r.addNotRegistry()
	}
}

func unresolved(arg string) bool {
	return strings.ContainsAny(arg, "$`") || strings.Contains(arg, "{{") || strings.Contains(arg, "${")
}

func pathLike(arg string) bool {
	lower := strings.ToLower(arg)
	for _, prefix := range []string{".", "/", "~", "git+", "git:", "http://", "https://", "file:", "svn+", "hg+", "bzr+"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, suffix := range []string{".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func (r *reader) notebook(data []byte) {
	var nb struct {
		Cells []struct {
			Type   string          `json:"cell_type"`
			Source json.RawMessage `json:"source"`
		} `json:"cells"`
	}
	if err := json.Unmarshal(data, &nb); err != nil {
		return
	}
	defer func() { r.cell = 0 }()
	for i, cell := range nb.Cells {
		if cell.Type != "code" || r.full() {
			continue
		}
		r.cell = i + 1
		var text string
		var parts []string
		switch {
		case json.Unmarshal(cell.Source, &text) == nil:
		case json.Unmarshal(cell.Source, &parts) == nil:
			text = strings.Join(parts, "")
		default:
			continue
		}
		r.lines([]byte(text), func(line string, n int) {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "%") {
				r.commands(trimmed[1:], n)
			}
		})
	}
}

func (r *reader) dockerfile(data []byte) {
	escape := "\\"
	if first, _, _ := bytes.Cut(data, []byte("\n")); strings.EqualFold(strings.TrimSpace(string(first)), "# escape=`") {
		escape = "`"
	}
	var instruction strings.Builder
	start := 0
	flush := func() {
		text := strings.TrimSpace(instruction.String())
		instruction.Reset()
		if text == "" {
			return
		}
		r.cdn(text, start)
		keyword, rest := text, ""
		if i := strings.IndexAny(text, " \t"); i >= 0 {
			keyword, rest = text[:i], text[i+1:]
		}
		if !strings.EqualFold(keyword, "RUN") {
			return
		}
		rest = strings.TrimSpace(rest)
		for strings.HasPrefix(rest, "--") {
			_, rest, _ = strings.Cut(rest, " ")
			rest = strings.TrimSpace(rest)
		}
		if strings.HasPrefix(rest, "[") {
			var exec []string
			if json.Unmarshal([]byte(rest), &exec) == nil {
				rest = strings.Join(exec, " ")
			}
		}
		r.commands(rest, start)
	}
	r.lines(data, func(line string, n int) {
		trimmed := strings.TrimSpace(line)
		if instruction.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				return
			}
			start = n
		} else if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return
		}
		if body, continued := strings.CutSuffix(trimmed, escape); continued {
			instruction.WriteString(body)
			instruction.WriteByte(' ')
			return
		}
		instruction.WriteString(trimmed)
		flush()
	})
	flush()
}

func (r *reader) scripts(data []byte) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if t, err := decoder.Token(); err != nil || t != json.Delim('{') {
		return
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return
		}
		if key != "scripts" {
			continue
		}
		r.scriptValues(data, value, int(decoder.InputOffset())-len(value))
	}
}

func (r *reader) scriptValues(data []byte, object json.RawMessage, offset int) {
	decoder := json.NewDecoder(bytes.NewReader(object))
	if t, err := decoder.Token(); err != nil || t != json.Delim('{') {
		return
	}
	for decoder.More() && !r.full() {
		if _, err := decoder.Token(); err != nil {
			return
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return
		}
		var command string
		if err := json.Unmarshal(raw, &command); err != nil {
			continue
		}
		at := offset + int(decoder.InputOffset())
		line := 1 + bytes.Count(data[:min(max(at, 0), len(data))], []byte("\n"))
		r.commands(command, line)
	}
}
