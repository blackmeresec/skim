package lockfile

import (
	"reflect"
	"strings"
	"testing"
)

func TestFinishSortsAndDropsRepeats(t *testing.T) {
	in := []Package{
		{Ecosystem: NPM, Name: "b", Version: "2.0.0"},
		{Ecosystem: PyPI, Name: "a", Version: "1.0"},
		{Ecosystem: NPM, Name: "b", Version: "1.0.0"},
		{Ecosystem: NPM, Name: "a", Version: "1.0.0", Line: 7},
		{Ecosystem: NPM, Name: "b", Version: "2.0.0", Line: 99},

		{Ecosystem: NPM, Name: "b", Version: "2.0.0", From: OtherRegistry, Registry: "npm.example"},
		{Ecosystem: NPM, Name: "b", Version: "2.0.0", From: OtherRegistry, Registry: "npm.example"},
	}
	want := []Package{
		{Ecosystem: NPM, Name: "a", Version: "1.0.0", Line: 7},
		{Ecosystem: NPM, Name: "b", Version: "1.0.0"},
		{Ecosystem: NPM, Name: "b", Version: "2.0.0"},
		{Ecosystem: NPM, Name: "b", Version: "2.0.0", From: OtherRegistry, Registry: "npm.example"},
		{Ecosystem: PyPI, Name: "a", Version: "1.0"},
	}
	if got := Finish(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := Finish(nil); len(got) != 0 {
		t.Errorf("nothing in, %+v out", got)
	}
}

func TestPlainField(t *testing.T) {
	for _, ok := range []string{"a", "@scope/name", "1.0.0-rc.1+build", "registry.npmjs.org:8443", strings.Repeat("a", MaxField)} {
		if !PlainField(ok) {
			t.Errorf("PlainField(%q) refused", ok)
		}
	}
	for _, bad := range []string{"", " ", "a b", "a\tb", "a\nb", "a\x00", "\x1b[31mred", "naïve", "a\x7f", strings.Repeat("a", MaxField+1)} {
		if PlainField(bad) {
			t.Errorf("PlainField(%q) accepted", bad)
		}
	}
}

func TestRegistryOf(t *testing.T) {
	cases := []struct {
		ecosystem, address string
		from               From
		registry           string
	}{
		{NPM, "", Public, ""},
		{NPM, "https://registry.npmjs.org/express/-/express-4.19.2.tgz", Public, ""},
		{NPM, "https://REGISTRY.NPMJS.ORG/express/-/express-4.19.2.tgz", Public, ""},
		{NPM, "https://registry.yarnpkg.com/express/-/express-4.19.2.tgz#abc", Public, ""},
		{NPM, "https://registry.npmjs.org:443/express/-/express-4.19.2.tgz", Public, ""},
		{NPM, "https://npm.internal.example/express/-/express-4.19.2.tgz", OtherRegistry, "npm.internal.example"},
		{NPM, "https://npm.internal.example:8443/a/-/a-1.0.0.tgz", OtherRegistry, "npm.internal.example:8443"},

		{NPM, "https://user:hunter2@npm.internal.example/a/-/a-1.0.0.tgz", OtherRegistry, "npm.internal.example"},

		{NPM, "https://registry.npmjs.org.evil.example/a/-/a-1.0.0.tgz", OtherRegistry, "registry.npmjs.org.evil.example"},
		{NPM, "https://evil.example/registry.npmjs.org/a/-/a-1.0.0.tgz", OtherRegistry, "evil.example"},
		{NPM, "http://registry.npmjs.org/a/-/a-1.0.0.tgz", Public, ""},

		{NPM, "https://registry.npmjs.org/express/-/express-4.19.2.tgz/", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org/express/-/extra/express-4.19.2.tgz", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org/express/-/express-4.19.2.tar.gz", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org/express/express-4.19.2.tgz", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org/lodash/-/node-ipc-10.1.1.tgz", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org/lodash/../node-ipc/-/node-ipc-10.1.1.tgz", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org/lodash/%2e%2e/node-ipc/-/node-ipc-10.1.1.tgz", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org//node-ipc/-/node-ipc-10.1.1.tgz", NotRegistry, ""},
		{NPM, "https://registry.yarnpkg.com/node-ipc/-/node-ipc-10.1.1.tgz%zz", NotRegistry, ""},
		{NPM, "https://registry.npmjs.org/", NotRegistry, ""},

		{NPM, "HTTPS://registry.npmjs.org/node-ipc/-/node%2Dipc-10.1.1.tgz", Public, ""},
		{NPM, `https://registry.npmjs.org/node-ipc\-\node-ipc-10.1.1.tgz`, Public, ""},
		{NPM, "git+https://github.com/user/repo.git#abc", NotRegistry, ""},
		{NPM, "git+ssh://git@github.com/user/repo.git", NotRegistry, ""},
		{NPM, "file:../local", NotRegistry, ""},
		{NPM, "github:user/repo", NotRegistry, ""},
		{NPM, "https://bad host/a", NotRegistry, ""},
		{NPM, "https://\x1b[31m.example/a", NotRegistry, ""},
		{PyPI, "https://pypi.org/simple", Public, ""},
		{PyPI, "https://files.pythonhosted.org/packages/a/b/c.whl", Public, ""},
		{PyPI, "https://pypi.internal.example/simple", OtherRegistry, "pypi.internal.example"},

		{PyPI, "https://registry.npmjs.org/x", OtherRegistry, "registry.npmjs.org"},
		{NPM, "https://pypi.org/simple", OtherRegistry, "pypi.org"},
	}
	for _, tc := range cases {
		from, registry := RegistryOf(tc.ecosystem, tc.address)
		if from != tc.from || registry != tc.registry {
			t.Errorf("RegistryOf(%s, %q) = %v, %q; want %v, %q", tc.ecosystem, tc.address, from, registry, tc.from, tc.registry)
		}
		if strings.Contains(registry, "hunter2") {
			t.Errorf("RegistryOf(%q) kept the password", tc.address)
		}
	}
}

func TestTarballIdentity(t *testing.T) {
	good := []struct{ address, name, version string }{
		{"https://registry.npmjs.org/express/-/express-4.19.2.tgz", "express", "4.19.2"},
		{"https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz", "node-ipc", "10.1.1"},
		{"https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz", "@babel/core", "7.24.0"},
		{"https://registry.npmjs.org/@babel%2fcore/-/core-7.24.0.tgz", "@babel/core", "7.24.0"},
		{"https://registry.npmjs.org/%40babel%2Fcore/-/core-7.24.0.tgz", "@babel/core", "7.24.0"},
		{"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c", "lodash", "4.17.21"},
		{"https://registry.npmjs.org/a/-/a-1.0.0-rc.1.tgz?token=x", "a", "1.0.0-rc.1"},

		{"https://artifacts.example/api/npm/npm-remote/lodash/-/lodash-4.17.21.tgz", "lodash", "4.17.21"},
		{"https://artifacts.example/api/npm/npm-remote/@types/node/-/node-20.11.0.tgz", "@types/node", "20.11.0"},
		{"http://localhost:4873/left-pad/-/left-pad-1.3.0.tgz", "left-pad", "1.3.0"},

		{"https://registry.npmjs.org/is-odd/-/is-odd-3.0.1-beta-2.tgz", "is-odd", "3.0.1-beta-2"},

		{"https://gitlab.example.com/api/v4/projects/42/packages/npm/@acme/widget/-/@acme/widget-1.2.3.tgz", "@acme/widget", "1.2.3"},

		{"https://npm.pkg.github.com/download/@acme/widget/1.2.3/0123456789abcdef", "@acme/widget", "1.2.3"},
		{"https://NPM.pkg.github.com/download/widget/1.2.3/0123456789abcdef", "widget", "1.2.3"},

		{"https://gitlab.example.com/api/v4/groups/5/-/packages/npm/@acme/widget/-/@acme/widget-1.2.3.tgz", "@acme/widget", "1.2.3"},
		{"https://gitlab.example.com/api/v4/groups/5/-/packages/npm/widget/-/widget-1.2.3.tgz", "widget", "1.2.3"},

		{"https://registry.npmjs.org/node-ipc/-/node%2Dipc-10.1.1.tgz", "node-ipc", "10.1.1"},
		{"https://registry.npmjs.org/node%2dipc/-/node-ipc-10.1.1.tgz", "node-ipc", "10.1.1"},
		{"HTTPS://Registry.NPMJS.org/node-ipc/-/node-ipc-10.1.1.tgz", "node-ipc", "10.1.1"},
		{`https://registry.npmjs.org/node-ipc\-\node-ipc-10.1.1.tgz`, "node-ipc", "10.1.1"},
		{"https://user:secret@registry.npmjs.org:443/node-ipc/-/node-ipc-10.1.1.tgz", "node-ipc", "10.1.1"},
		{"https://user@NPM.pkg.github.com:443/download/widget/1.2.3/0123456789abcdef", "widget", "1.2.3"},
	}
	for _, tc := range good {
		name, version, ok := TarballIdentity(tc.address)
		if !ok || name != tc.name || version != tc.version {
			t.Errorf("TarballIdentity(%q) = %q, %q, %v; want %q, %q", tc.address, name, version, ok, tc.name, tc.version)
		}
	}
	bad := []string{
		"",
		"registry.npmjs.org/express/-/express-4.19.2.tgz",
		"git+https://github.com/user/repo.git#abc",
		"file:../express-4.19.2.tgz",
		"https://registry.npmjs.org",
		"https://registry.npmjs.org/express",
		"https://example.com/downloads/express-4.19.2.tgz",

		"https://registry.npmjs.org/lodash/-/node-ipc-10.1.1.tgz",
		"https://registry.npmjs.org/express/-/express-4.19.2.zip",
		"https://registry.npmjs.org/express/-/express-.tgz",
		"https://registry.npmjs.org/express/-/sub/express-4.19.2.tgz",
		"https://registry.npmjs.org/@scope/-/scope-1.0.0.tgz",
		"https://registry.npmjs.org/ex press/-/ex press-1.0.0.tgz",
		"https://registry.npmjs.org/a/-/a-1.0.0\x1b[31m.tgz",
		"https://registry.npmjs.org/" + strings.Repeat("a", 5000) + "/-/a-1.0.0.tgz",

		"https://example.com/download/widget/1.2.3/0123456789abcdef",
		"https://npm.pkg.github.com/download/@acme/widget/1.2.3",
		"https://npm.pkg.github.com/download/widget/1.2.3/0123/more",
		"https://npm.pkg.github.com/@acme/widget",

		"https://gitlab.example.com/packages/npm/@acme/widget/-/@other/widget-1.2.3.tgz",

		"https://registry.npmjs.org/express/-/express-4.19.2.tgz/",
		"https://registry.npmjs.org//express/-/express-4.19.2.tgz",
		"https://registry.npmjs.org/lodash/../express/-/express-4.19.2.tgz",
		"https://registry.npmjs.org/lodash/./express/-/express-4.19.2.tgz",
		"https://registry.npmjs.org/lodash/%2E%2E/express/-/express-4.19.2.tgz",
		"https://registry.npmjs.org/express/-/express-4.19.2.tgz%zz",
		"https://registry.npmjs.org/express/-/express-4.19.2.tgz%2f..",
	}
	for _, address := range bad {
		if name, version, ok := TarballIdentity(address); ok {
			t.Errorf("TarballIdentity(%q) = %q, %q: it names nothing this function can read", address, name, version)
		}
	}
}

func FuzzAddresses(f *testing.F) {
	for _, s := range []string{"https://registry.npmjs.org/@babel%2fcore/-/core-7.24.0.tgz#x", "https://u:p@h/a/-/a-1.tgz", "git+ssh://git@h/x", "", "https://", "https:///-/", "http://h/@/-/-.tgz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, address string) {
		for _, ecosystem := range []string{NPM, PyPI} {
			from, registry := RegistryOf(ecosystem, address)
			if (from == OtherRegistry) != (registry != "") {
				t.Fatalf("RegistryOf(%q) = %v with registry %q", address, from, registry)
			}
			if registry != "" && !PlainField(registry) {
				t.Fatalf("RegistryOf(%q) gave a registry that is not a plain field: %q", address, registry)
			}
		}
		if name, version, ok := TarballIdentity(address); ok && (!PlainField(name) || !PlainField(version)) {
			t.Fatalf("TarballIdentity(%q) = %q, %q", address, name, version)
		}
	})
}
