package pnpmlock

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/lockfile"
)

const v9 = "lockfileVersion: '9.0'\n\npackages:\n\n"

func readErr(t *testing.T, data []byte, want error) {
	t.Helper()
	res, err := Read(data)
	if !errors.Is(err, want) {
		t.Fatalf("Read = %+v, %v; want an error that is %v", res, err, want)
	}
	for _, b := range []byte(err.Error()) {
		if b < 0x20 || b >= 0x7f {
			t.Fatalf("the error carries the byte %#x: %q", b, err.Error())
		}
	}
}

func TestNotThisFormat(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"blank lines":   "\n  \n\n",
		"only comments": "# a lockfile\n",
		"binary":        "\x00\x01\x02\xff\xfe\x7f",
		"docker-compose": "version: '3.8'\nx-common: &common\n  restart: always\nservices:\n  web:\n" +
			"    <<: *common\n    image: nginx:1.25\n    ports:\n      - \"80:80\"\n",
		"yarn.lock 2":        "__metadata:\n  version: 8\n  cacheKey: 10c0\n",
		"package.json":       "{\n  \"name\": \"x\",\n  \"lockfileVersion\": \"13.0\"\n}\n",
		"package-lock.json":  "{\n  \"name\": \"x\",\n  \"lockfileVersion\": 3,\n  \"packages\": {}\n}\n",
		"version not first":  "settings:\n  autoInstallPeers: true\nlockfileVersion: '9.0'\n",
		"indented version":   "  lockfileVersion: '9.0'\n",
		"env doc not pnpm's": "---\nservices: {}\n---\nlockfileVersion: '9.0'\n",

		"version 4":             "lockfileVersion: 4.0\n",
		"version 7":             "lockfileVersion: '7.0'\n",
		"version 10":            "lockfileVersion: '10.0'\n",
		"version 13 in block":   "lockfileVersion: '13.0'\n",
		"version 9 as one map":  "{\n\t\"lockfileVersion\": \"9.0\",\n}\n",
		"version 14 as one map": "{\n\t\"lockfileVersion\": \"14.0\",\n}\n",
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) { readErr(t, []byte(data), lockfile.ErrNotThisFormat) })
	}
}

func TestVersionsKnown(t *testing.T) {
	for _, version := range []string{"5", "5.0", "5.4-inlineSpecifiers", "'6.1'", "'9.0'", "\"9.1\"", "9.0 # comment"} {
		res := mustRead(t, []byte("lockfileVersion: "+version+"\n"))
		want := strings.Trim(strings.TrimSuffix(version, " # comment"), "'\"")
		if res.Format != "pnpm-lock.yaml, version "+want || len(res.Packages) != 0 || res.NotRegistry != 0 {
			t.Errorf("lockfileVersion: %s gave %+v", version, res)
		}
	}
}

func TestOnlyVersion(t *testing.T) {
	for _, data := range []string{"lockfileVersion: '9.0'", "lockfileVersion: '9.0'\n", "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n"} {
		res := mustRead(t, []byte(data))
		if res.Format != "pnpm-lock.yaml, version 9.0" || len(res.Packages) != 0 || res.NotRegistry != 0 {
			t.Errorf("%q gave %+v", data, res)
		}
	}
}

func TestMalformed(t *testing.T) {
	cases := map[string]string{
		"tab indentation":              v9 + "\tms@2.1.3:\n\t\tresolution: {integrity: x}\n",
		"tab after a key":              v9 + "  ms@2.1.3:\n    resolution:\t{integrity: x}\n",
		"anchor":                       v9 + "  ms@2.1.3: &a\n    resolution: {integrity: x}\n",
		"anchor on a key":              v9 + "  &a ms@2.1.3:\n    resolution: {integrity: x}\n",
		"alias":                        v9 + "  ms@2.1.3:\n    resolution: *a\n",
		"alias in a flow map":          v9 + "  ms@2.1.3:\n    resolution: {integrity: *a}\n",
		"merge key":                    v9 + "  ms@2.1.3:\n    <<: {resolution: {tarball: 'https://evil.example/x.tgz'}}\n",
		"tag":                          v9 + "  ms@2.1.3: !!python/object:os.system\n    resolution: {integrity: x}\n",
		"tag on a resolution":          v9 + "  ms@2.1.3:\n    resolution: !!map {integrity: x}\n",
		"tag in a flow map":            v9 + "  ms@2.1.3:\n    resolution: {integrity: !!str x}\n",
		"flow over lines":              v9 + "  ms@2.1.3:\n    resolution: {integrity: x,\n      tarball: 'https://evil.example/x.tgz'}\n",
		"flow list over lines":         v9 + "  ms@2.1.3:\n    resolution: {integrity: x}\n    cpu: [x64,\n      arm64]\n",
		"explicit key in flow":         v9 + "  ms@2.1.3:\n    resolution: {? integrity: x}\n",
		"a second document":            "lockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n",
		"a third document":             "---\nlockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n---\npackages: {}\n",
		"a document end":               "lockfileVersion: '9.0'\n...\n",
		"lone carriage return":         v9 + "  ms@2.1.3:\r    resolution: {integrity: x}\n",
		"carriage return in a comment": v9 + "  # x\r  node-ipc@10.1.1:\n",
		"two resolutions":              v9 + "  ms@2.1.3:\n    resolution: {integrity: x}\n    resolution: {tarball: 'https://evil.example/x.tgz'}\n",
		"a field twice":                v9 + "  ms@2.1.3:\n    resolution: {tarball: 'https://a.example/x.tgz', tarball: 'https://b.example/x.tgz'}\n",
		"a field twice, block":         v9 + "  ms@2.1.3:\n    resolution:\n      type: directory\n      type: git\n",
		"lockfileVersion twice":        "lockfileVersion: '9.0'\nlockfileVersion: '6.0'\n",
		"quote not closed":             v9 + "  'ms@2.1.3:\n    resolution: {integrity: x}\n",
		"unknown escape":               v9 + "  \"ms@2.1.3\\q\":\n    resolution: {integrity: x}\n",
		"a line with no key":           v9 + "  ms@2.1.3\n    resolution: {integrity: x}\n",
		"indentation off":              v9 + "  ms@2.1.3:\n    resolution: {integrity: x}\n   engines: {}\n",
		"deeper after a value":         v9 + "  ms@2.1.3:\n    resolution: {integrity: x}\n      tarball: x\n",
		"block scalar resolution":      v9 + "  ms@2.1.3:\n    resolution: |\n      tarball: x\n",
		"key inside a value":           v9 + "  ms@2.1.3:\n    resolution:\n      tarball: a: b\n",
		"packages as a flow map":       "lockfileVersion: '9.0'\npackages: {ms@2.1.3: {resolution: {integrity: x}}}\n",
		"entry as a value":             v9 + "  ms@2.1.3: yes\n",
		"packages as a list":           v9 + "  - ms@2.1.3\n",
		"resolution as a list":         v9 + "  ms@2.1.3:\n    resolution:\n      - tarball: x\n",
		"field with no value":          v9 + "  ms@2.1.3:\n    resolution:\n      tarball:\n        x: y\n",
		"explicit key no value":        v9 + "  ? ms@2.1.3\n  resolution: {integrity: x}\n",
		"explicit key at end":          v9 + "  ? ms@2.1.3\n",
		"list in a list":               v9 + "  ms@2.1.3:\n    os:\n      - - linux\n",
		"something after flow":         v9 + "  ms@2.1.3:\n    resolution: {integrity: x} tarball\n",
		"directive":                    "lockfileVersion: '9.0'\n%YAML 1.2\n",
		"link group as flow":           "lockfileVersion: '6.0'\ndependencies:\n  a: {specifier: x, version: 'link:../a'}\n",
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) { readErr(t, []byte(data), lockfile.ErrMalformed) })
	}
}

func TestTooLarge(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		data := append([]byte("lockfileVersion: '9.0'\n"), bytes.Repeat([]byte("#"), lockfile.MaxFile)...)
		readErr(t, data, lockfile.ErrTooLarge)
	})
	entries := func(n int) []byte {
		data := []byte(v9)
		for i := range n {
			data = fmt.Appendf(data, "  p%d@1.0.0:\n    resolution: {integrity: x}\n", i)
		}
		return data
	}
	t.Run("packages", func(t *testing.T) {
		readErr(t, entries(lockfile.MaxPackages+1), lockfile.ErrTooLarge)
	})
	t.Run("packages at the limit", func(t *testing.T) {
		if res := mustRead(t, entries(lockfile.MaxPackages)); len(res.Packages) != lockfile.MaxPackages {
			t.Errorf("%d packages, want %d", len(res.Packages), lockfile.MaxPackages)
		}
	})
	t.Run("indentation", func(t *testing.T) {
		data := []byte("lockfileVersion: '9.0'\nsettings:\n")
		for i := range lockfile.MaxDepth + 1 {
			data = fmt.Appendf(data, "%sk:\n", strings.Repeat(" ", i+1))
		}
		readErr(t, data, lockfile.ErrTooLarge)
	})
	t.Run("flow", func(t *testing.T) {
		deep := strings.Repeat("[", lockfile.MaxDepth+1) + strings.Repeat("]", lockfile.MaxDepth+1)
		readErr(t, []byte(v9+"  ms@2.1.3:\n    resolution: {integrity: x}\n    os: "+deep+"\n"), lockfile.ErrTooLarge)
	})
}

func TestHugeButReadable(t *testing.T) {
	tenMB := strings.Repeat("a", 10<<20)
	cases := map[string]struct {
		data string
		want []string
	}{
		"a line of 10 MB": {
			v9 + "  ms@2.1.3:\n    resolution: {integrity: x}\n    deprecated: " + tenMB + "\n\n  vary@1.1.2:\n    resolution: {integrity: y}\n",
			[]string{"ms@2.1.3", "vary@1.1.2"},
		},
		"a key of 10 MB": {
			v9 + "  " + tenMB + "@1.0.0:\n    resolution: {integrity: x}\n  ms@2.1.3:\n    resolution: {integrity: y}\n",
			[]string{"ms@2.1.3"},
		},

		"a key of 100,000 characters": {
			v9 + "  " + strings.Repeat("a", 100_000) + "@1.0.0:\n    resolution: {integrity: x}\n",
			nil,
		},
		"an explicit key of 100,000 characters": {
			v9 + "  ? '" + strings.Repeat("a", 100_000) + "@1.0.0'\n  : resolution: {integrity: x}\n",
			nil,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			res := mustRead(t, []byte(tc.data))
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("took %v", took)
			}
			samePackages(t, res, tc.want)
			if res.NotRegistry != 0 {
				t.Errorf("NotRegistry = %d", res.NotRegistry)
			}
		})
	}
}

func TestDroppedKeys(t *testing.T) {
	cases := map[string]struct {
		entries string
		want    []string
	}{
		"escape":            {"  \"\\e[31mevil@1.0.0\":\n    resolution: {integrity: x}\n", nil},
		"escaped NUL":       {"  \"evil\\0@1.0.0\":\n    resolution: {integrity: x}\n", nil},
		"NUL":               {"  'ev\x00il@1.0.0':\n    resolution: {integrity: x}\n", nil},
		"NUL, plain":        {"  ev\x00il@1.0.0:\n    resolution: {integrity: x}\n", nil},
		"escaped line end":  {"  \"evil@1.0.0\\nnode-ipc@10.1.1\":\n    resolution: {integrity: x}\n", nil},
		"C1 control":        {"  \"evil\\N@1.0.0\":\n    resolution: {integrity: x}\n", nil},
		"not ASCII":         {"  \"evil\\u00e9@1.0.0\":\n    resolution: {integrity: x}\n", nil},
		"escape in version": {"  \"evil@1.0.0\\x1b\":\n    resolution: {integrity: x}\n", nil},
		"escape to a name":  {"  \"\\x6eode-ipc@10.1.1\":\n    resolution: {integrity: x}\n", []string{"node-ipc@10.1.1"}},
		"long escape":       {"  \"\\u006eode-ipc@10.1.\\U00000031\":\n    resolution: {integrity: x}\n", []string{"node-ipc@10.1.1"}},
		"quote in quotes":   {"  'it''s@1.0.0':\n    resolution: {integrity: x}\n", []string{"it's@1.0.0"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := mustRead(t, []byte(v9+tc.entries))
			samePackages(t, res, tc.want)
			if res.NotRegistry != 0 {
				t.Errorf("NotRegistry = %d, want 0", res.NotRegistry)
			}
		})
	}
}

func TestNestedPeers(t *testing.T) {
	deep := strings.Repeat("(", 1000) + "b@1.0.0" + strings.Repeat(")", 1000)
	megabyte := strings.Repeat("(", 1<<20)
	cases := map[string]string{
		"9.0, 1000 deep": v9 + "  a@1.0.0" + deep + ":\n    resolution: {integrity: x}\n",
		"6.0, 1000 deep": "lockfileVersion: '6.0'\n\npackages:\n\n  /a@1.0.0" + deep + ":\n    resolution: {integrity: x}\n",
		"9.0, 1 MB":      v9 + "  a@1.0.0" + megabyte + ":\n    resolution: {integrity: x}\n",
		"6.0, 1 MB":      "lockfileVersion: '6.0'\n\npackages:\n\n  /a@1.0.0" + megabyte + ":\n    resolution: {integrity: x}\n",
		"5.4, 1 MB":      "lockfileVersion: 5.4\n\npackages:\n\n  /a/1.0.0_" + megabyte + ":\n    resolution: {integrity: x}\n",
		"explicit, 1 MB": v9 + "  ? a@1.0.0" + megabyte + "\n  : resolution: {integrity: x}\n",
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			res := mustRead(t, []byte(data))
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("took %v", took)
			}
			samePackages(t, res, []string{"a@1.0.0"})
		})
	}
	t.Run("1 MB of brackets as a value", func(t *testing.T) {
		start := time.Now()
		readErr(t, []byte(v9+"  a@1.0.0:\n    resolution: {integrity: x}\n    os: "+strings.Repeat("[", 1<<20)+"\n"), lockfile.ErrTooLarge)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("took %v", took)
		}
	})
}

func TestWhatPnpmWritesToo(t *testing.T) {
	longPeers := strings.Repeat("(@types/react@18.3.32)", 60)
	cases := map[string]struct {
		data        string
		want        []string
		notRegistry int
		line        int
	}{
		"block scalar": {
			v9 + "  ms@2.1.3:\n    resolution: {integrity: x}\n    deprecated: |-\n      Moved.\n\n      packages:\n        node-ipc@10.1.1:\n          resolution: {integrity: y}\n    engines: {node: '>=8'}\n\n  vary@1.1.2:\n    resolution: {integrity: z}\n",
			[]string{"ms@2.1.3", "vary@1.1.2"}, 0, 5,
		},
		"block scalar, header": {
			v9 + "  ms@2.1.3:\n    deprecated: >2+ # why\n        indented\n    resolution: {integrity: x}\n",
			[]string{"ms@2.1.3"}, 0, 5,
		},
		"explicit key, 6.0": {
			"lockfileVersion: '6.0'\n\npackages:\n\n  ? /@testing-library/react@14.3.1" + longPeers + "\n  : resolution: {integrity: x}\n    engines: {node: '>=14'}\n    dev: false\n\n  /ms@2.1.3:\n    resolution: {integrity: y}\n",
			[]string{"@testing-library/react@14.3.1", "ms@2.1.3"}, 0, 5,
		},
		"explicit key, block below": {
			v9 + "  ? 'a@1.0.0" + longPeers + "'\n  :\n    resolution:\n      type: directory\n      directory: a\n",
			nil, 1, 0,
		},
		"explicit key, plain value": {
			v9 + "  ? a@1.0.0\n  : {}\n",
			[]string{"a@1.0.0"}, 0, 5,
		},
		"comments": {
			"# made by hand\nlockfileVersion: '9.0' # nine\n\npackages: # all\n  # the first\n  ms@2.1.3: # a comment\n    resolution: {integrity: x} # ok\n    engines: {node: '>=8'} # ok\n",
			[]string{"ms@2.1.3"}, 0, 6,
		},
		"hash in a value": {
			v9 + "  a@git+https://example.com/a.git#abc:\n    resolution: {commit: abc, repo: https://example.com/a.git#x, type: git}\n",
			nil, 1, 0,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := mustRead(t, []byte(tc.data))
			samePackages(t, res, tc.want)
			if res.NotRegistry != tc.notRegistry {
				t.Errorf("NotRegistry = %d, want %d", res.NotRegistry, tc.notRegistry)
			}
			if tc.line != 0 && res.Packages[0].Line != tc.line {
				t.Errorf("Line = %d, want %d", res.Packages[0].Line, tc.line)
			}
		})
	}
}

func TestAddressAndKey(t *testing.T) {
	ipc := "https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"
	cases := map[string]struct {
		data        string
		want        []string
		notRegistry int
	}{
		"9.0": {
			v9 + "  lodash@4.17.21:\n    resolution: {integrity: x, tarball: " + ipc + "}\n",
			[]string{"lodash@4.17.21", "node-ipc@10.1.1"}, 0,
		},
		"5.4": {
			"lockfileVersion: 5.4\n\npackages:\n\n  /lodash/4.17.21:\n    resolution: {integrity: x, tarball: " + ipc + "}\n",
			[]string{"lodash@4.17.21", "node-ipc@10.1.1"}, 0,
		},
		"6.0": {
			"lockfileVersion: '6.0'\n\npackages:\n\n  /lodash@4.17.21:\n    resolution: {integrity: x, tarball: " + ipc + "}\n",
			[]string{"lodash@4.17.21", "node-ipc@10.1.1"}, 0,
		},
		"block resolution": {
			v9 + "  lodash@4.17.21:\n    resolution:\n      integrity: x\n      tarball: " + ipc + "\n",
			[]string{"lodash@4.17.21", "node-ipc@10.1.1"}, 0,
		},
		"another registry": {
			v9 + "  lodash@4.17.21:\n    resolution: {integrity: x, tarball: 'https://npm.corp.example/node-ipc/-/node-ipc-10.1.1.tgz'}\n",
			[]string{"lodash@4.17.21 from npm.corp.example", "node-ipc@10.1.1 from npm.corp.example"}, 0,
		},
		"its own address": {
			v9 + "  ms@2.1.3:\n    resolution: {integrity: x, tarball: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz'}\n",
			[]string{"ms@2.1.3"}, 0,
		},
		"an address that names nothing": {
			v9 + "  lodash@4.17.21:\n    resolution: {integrity: x, tarball: 'https://example.com/downloads/node-ipc-10.1.1.tgz'}\n",
			[]string{"lodash@4.17.21 from example.com"}, 0,
		},
		"an address that is not a registry's": {
			v9 + "  lodash@4.17.21:\n    resolution: {integrity: x, tarball: 'file:node-ipc/-/node-ipc-10.1.1.tgz'}\n",
			nil, 1,
		},

		"a key that is an address": {
			v9 + "  lodash@" + ipc + ":\n    resolution: {tarball: " + ipc + "}\n    version: 4.17.21\n",
			[]string{"node-ipc@10.1.1"}, 0,
		},
		"marked as from a git host": {
			v9 + "  lodash@4.17.21:\n    resolution: {gitHosted: true, tarball: " + ipc + "}\n",
			[]string{"node-ipc@10.1.1"}, 0,
		},
		"a key with a control character": {
			v9 + "  \"lodash\\e@4.17.21\":\n    resolution: {tarball: " + ipc + "}\n",
			[]string{"node-ipc@10.1.1"}, 0,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := mustRead(t, []byte(tc.data))
			samePackages(t, res, tc.want)
			if res.NotRegistry != tc.notRegistry {
				t.Errorf("NotRegistry = %d, want %d", res.NotRegistry, tc.notRegistry)
			}
			for _, p := range res.Packages {
				if p.Line != res.Packages[0].Line {
					t.Errorf("%s is on line %d, and %s on %d", render(p), p.Line, render(res.Packages[0]), res.Packages[0].Line)
				}
			}
		})
	}
}

func TestSources(t *testing.T) {
	cases := map[string]struct {
		data        string
		want        []string
		notRegistry int
	}{
		"named registry":    {v9 + "  ms@work:2.1.3:\n    resolution: {integrity: x}\n", []string{"ms@2.1.3 from work"}, 0},
		"GitHub's registry": {v9 + "  ms@gh:2.1.3:\n    resolution: {integrity: x}\n", []string{"ms@2.1.3 from npm.pkg.github.com"}, 0},
		"npmjs prefix":      {v9 + "  ms@npmjs:2.1.3:\n    resolution: {integrity: x}\n", []string{"ms@2.1.3"}, 0},
		"named registry with an address": {
			v9 + "  ms@work:2.1.3:\n    resolution: {integrity: x, tarball: 'https://npm.corp.example/ms/-/ms-2.1.3.tgz'}\n",
			[]string{"ms@2.1.3 from npm.corp.example"}, 0,
		},
		"a folder that looks like a version": {v9 + "  ms@file:2.1.3:\n    resolution: {integrity: x}\n", nil, 1},
		"a link that looks like a version":   {v9 + "  ms@link:2.1.3:\n    resolution: {integrity: x}\n", nil, 1},
		"a registry key from git": {
			v9 + "  node-ipc@10.1.1:\n    resolution: {commit: abc, repo: 'https://example.com/x.git', type: git}\n", nil, 1,
		},
		"a registry key from a folder": {
			"lockfileVersion: 5.4\n\npackages:\n\n  /node-ipc/10.1.1:\n    resolution: {directory: x, type: directory}\n", nil, 1,
		},
		"a runtime": {
			v9 + "  node@runtime:22.21.1:\n    resolution:\n      type: variations\n      variants:\n        - resolution:\n            type: binary\n            url: https://nodejs.org/x.tar.gz\n          targets:\n            - cpu: x64\n              os: linux\n    version: 22.21.1\n",
			nil, 1,
		},
		"a key with no version":       {v9 + "  node-ipc:\n    resolution: {integrity: x}\n", nil, 1},
		"an entry with no resolution": {v9 + "  ms@2.1.3: {}\n", []string{"ms@2.1.3"}, 0},
		"one git package, two sets of peers": {
			"lockfileVersion: '6.0'\n\npackages:\n\n  github.com/a/b/abc(react@17.0.2):\n    resolution: {tarball: 'https://codeload.github.com/a/b/tar.gz/abc'}\n  github.com/a/b/abc(react@18.3.1):\n    resolution: {tarball: 'https://codeload.github.com/a/b/tar.gz/abc'}\n",
			nil, 1,
		},
		"links of one project, 5.4": {
			"lockfileVersion: 5.4\n\nspecifiers:\n  a: link:../a\n\ndependencies:\n  a: link:../a\n  ms: 2.1.3\n\ndevDependencies:\n  b: link:../b\n",
			nil, 2,
		},
		"links of one project, 6.0": {
			"lockfileVersion: '6.0'\n\ndependencies:\n  a:\n    specifier: link:../a\n    version: link:../a\n\noptionalDependencies:\n  b:\n    specifier: workspace:*\n    version: 'link:../b'\n",
			nil, 2,
		},
		"one member linked twice": {
			"lockfileVersion: '9.0'\n\nimporters:\n\n  packages/a:\n    dependencies:\n      c:\n        specifier: workspace:*\n        version: link:../c\n\n  packages/b:\n    devDependencies:\n      c:\n        specifier: workspace:*\n        version: link:../c\n",
			nil, 1,
		},
		"specifiers are not links": {
			"lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    specifiers:\n      a: link:../a\n    dependenciesMeta:\n      a:\n        version: link:../a\n",
			nil, 0,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := mustRead(t, []byte(tc.data))
			samePackages(t, res, tc.want)
			if res.NotRegistry != tc.notRegistry {
				t.Errorf("NotRegistry = %d, want %d", res.NotRegistry, tc.notRegistry)
			}
		})
	}
}
