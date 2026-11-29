package refs

import (
	"net/url"
	"regexp"
	"strings"

	"blackmere.dev/skim/lockfile"
)

func (r *reader) commands(line string, n int) {
	for _, words := range split(line) {
		for i := range words {
			if r.full() {
				return
			}
			if r.command(words, i, n) {
				break
			}
		}
	}
}

func split(line string) [][]string {
	var commands [][]string
	var words []string
	var word strings.Builder
	inWord := false
	endWord := func() {
		if inWord {
			words = append(words, word.String())
			word.Reset()
			inWord = false
		}
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			commands = append(commands, words)
			words = nil
		}
	}
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == '"' && c == '\\' && i+1 < len(line):
			i++
			word.WriteByte(line[i])
		case quote != 0:
			word.WriteByte(c)
		case c == '\'' || c == '"':
			quote = c
			inWord = true
		case c == '\\' && i+1 < len(line):
			i++
			word.WriteByte(line[i])
			inWord = true
		case c == ' ' || c == '\t':
			endWord()
		case c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '\n':
			endCommand()
		case c == '#' && !inWord:
			endCommand()
			return commands
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	endCommand()
	return commands
}

const (
	everyArgument = iota
	firstArgument
	npmPrefixed
)

type form struct {
	words     []string
	ecosystem string
	takes     int
}

var forms = []form{
	{[]string{"pip", "install"}, lockfile.PyPI, everyArgument},
	{[]string{"-m", "pip", "install"}, lockfile.PyPI, everyArgument},
	{[]string{"uv", "pip", "install"}, lockfile.PyPI, everyArgument},
	{[]string{"uv", "add"}, lockfile.PyPI, everyArgument},
	{[]string{"uv", "tool", "install"}, lockfile.PyPI, everyArgument},
	{[]string{"uv", "tool", "run"}, lockfile.PyPI, firstArgument},
	{[]string{"uvx"}, lockfile.PyPI, firstArgument},
	{[]string{"pipx", "install"}, lockfile.PyPI, everyArgument},
	{[]string{"pipx", "run"}, lockfile.PyPI, firstArgument},
	{[]string{"poetry", "add"}, lockfile.PyPI, everyArgument},
	{[]string{"pdm", "add"}, lockfile.PyPI, everyArgument},
	{[]string{"npm", "install"}, lockfile.NPM, everyArgument},
	{[]string{"npm", "i"}, lockfile.NPM, everyArgument},
	{[]string{"npm", "add"}, lockfile.NPM, everyArgument},
	{[]string{"npm", "in"}, lockfile.NPM, everyArgument},
	{[]string{"npm", "isntall"}, lockfile.NPM, everyArgument},
	{[]string{"npm", "exec"}, lockfile.NPM, firstArgument},
	{[]string{"npx"}, lockfile.NPM, firstArgument},
	{[]string{"pnpm", "add"}, lockfile.NPM, everyArgument},
	{[]string{"pnpm", "install"}, lockfile.NPM, everyArgument},
	{[]string{"pnpm", "i"}, lockfile.NPM, everyArgument},
	{[]string{"pnpm", "dlx"}, lockfile.NPM, firstArgument},
	{[]string{"pnpx"}, lockfile.NPM, firstArgument},
	{[]string{"yarn", "add"}, lockfile.NPM, everyArgument},
	{[]string{"yarn", "global", "add"}, lockfile.NPM, everyArgument},
	{[]string{"yarn", "dlx"}, lockfile.NPM, firstArgument},
	{[]string{"bun", "add"}, lockfile.NPM, everyArgument},
	{[]string{"bun", "a"}, lockfile.NPM, everyArgument},
	{[]string{"bun", "install"}, lockfile.NPM, everyArgument},
	{[]string{"bun", "i"}, lockfile.NPM, everyArgument},
	{[]string{"bun", "x"}, lockfile.NPM, firstArgument},
	{[]string{"bunx"}, lockfile.NPM, firstArgument},
	{[]string{"deno", "add"}, lockfile.NPM, npmPrefixed},
	{[]string{"deno", "install"}, lockfile.NPM, npmPrefixed},
	{[]string{"deno", "run"}, lockfile.NPM, npmPrefixed},
}

var pipName = regexp.MustCompile(`^pip(3(\.[0-9]+)?)?$`)

func program(word string) string {
	word = pathBase(strings.TrimPrefix(word, "@"))
	if pipName.MatchString(word) {
		return "pip"
	}
	return strings.TrimSuffix(word, ".exe")
}

func (r *reader) command(words []string, i, n int) bool {
	for _, f := range forms {
		if len(words)-i < len(f.words) {
			continue
		}
		matched := program(words[i]) == f.words[0]
		for j := 1; matched && j < len(f.words); j++ {
			matched = words[i+j] == f.words[j]
		}
		if !matched {
			continue
		}
		r.arguments(f, words[i+len(f.words):], n)
		return true
	}
	return false
}

var valued = map[string]bool{
	"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-e": true, "--editable": true,
	"-i": true, "--index-url": true, "--extra-index-url": true, "--index": true, "--default-index": true,
	"-f": true, "--find-links": true, "-t": true, "--target": true, "--prefix": true, "--root": true,
	"--src": true, "--python": true, "-p": true, "--python-version": true, "--platform": true,
	"--implementation": true, "--abi": true, "--only-binary": true, "--no-binary": true,
	"--progress-bar": true, "--cache-dir": true, "--log": true, "--proxy": true, "--retries": true,
	"--timeout": true, "--exists-action": true, "--trusted-host": true, "--cert": true,
	"--client-cert": true, "--report": true, "--upgrade-strategy": true, "--override": true,
	"--group": true, "--extra": true, "--optional": true, "--with-requirements": true,
	"--from": true, "--with": true, "-w": true, "--spec": true, "--package": true,

	"--registry": true, "--cache": true, "--workspace": true, "--tag": true, "--omit": true,
	"--include": true, "--install-strategy": true, "-C": true, "--dir": true, "--filter": true,
	"-F": true, "--cwd": true, "--loglevel": true, "--save-prefix": true, "--userconfig": true,
	"--globalconfig": true, "--call": true, "--config": true, "--backend": true,
}

func (r *reader) arguments(f form, args []string, n int) {
	from, registry := lockfile.Public, ""
	var named []string
	sawFrom := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if f.takes == firstArgument && !sawFrom && i+1 < len(args) {
				named = append(named, args[i+1])
			}
			break
		}
		if strings.HasPrefix(arg, "-") {
			option, value, hasValue := strings.Cut(arg, "=")
			if !hasValue && valued[option] && i+1 < len(args) {
				i++
				value, hasValue = args[i], true
			}
			if !hasValue {
				continue
			}
			switch option {
			case "--registry", "-i", "--index-url", "--default-index":
				from, registry = registryOf(f.ecosystem, value)
			case "--from", "--spec":
				named = append(named, value)
				sawFrom = true
			case "--with", "-w":
				if f.ecosystem == lockfile.PyPI {
					named = append(named, value)
				}
			case "--package", "-p":
				if f.ecosystem == lockfile.NPM {
					named = append(named, value)
					sawFrom = true
				}
			}
			continue
		}
		if f.takes == firstArgument {
			if !sawFrom {
				named = append(named, arg)
			}
			break
		}
		named = append(named, arg)
	}
	for _, arg := range named {
		switch {
		case f.takes == npmPrefixed && !strings.HasPrefix(arg, "npm:"):
		case f.ecosystem == lockfile.PyPI:
			if m := uvAt.FindStringSubmatch(arg); m != nil && f.takes == firstArgument {
				if m[2] == "latest" {
					r.addUnpinned()
					continue
				}
				arg = m[1] + "==" + m[2]
			}
			r.pypi(arg, from, registry, n)
		default:
			r.npmArgument(arg, from, registry, n)
		}
	}
}

var uvAt = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?)@([^/:@\s]+)$`)

var npmShorthand = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(#.*)?$`)

func (r *reader) npmArgument(arg string, from lockfile.From, registry string, n int) {
	if unresolved(arg) {
		r.addUnpinned()
		return
	}
	arg = strings.TrimPrefix(arg, "npm:")
	if at := strings.Index(arg, "@npm:"); at > 0 {
		arg = arg[at+len("@npm:"):]
	}
	lower := strings.ToLower(arg)
	for _, prefix := range []string{"git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:", "file:", "link:", "workspace:", "http://", "https://", "./", "../", "/", "~", "jsr:"} {
		if strings.HasPrefix(lower, prefix) {
			if prefix != "jsr:" {
				r.addNotRegistry()
			}
			return
		}
	}
	if strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") || (!strings.HasPrefix(arg, "@") && npmShorthand.MatchString(arg)) {
		r.addNotRegistry()
		return
	}
	name, version := arg, ""
	if at := strings.LastIndexByte(arg, '@'); at > 0 {
		name, version = arg[:at], arg[at+1:]
	}
	if !npmName.MatchString(name) {
		return
	}
	r.npm(name, version, from, registry, n)
}

func registryOf(ecosystem, address string) (lockfile.From, string) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return lockfile.Public, ""
	}
	host := strings.ToLower(u.Hostname())
	public := map[string]bool{"registry.npmjs.org": true, "registry.yarnpkg.com": true}
	if ecosystem == lockfile.PyPI {
		public = map[string]bool{"pypi.org": true, "pypi.python.org": true, "files.pythonhosted.org": true}
	}
	if public[host] {
		return lockfile.Public, ""
	}
	return lockfile.OtherRegistry, host
}
