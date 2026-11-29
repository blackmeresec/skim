package npmlock

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"blackmere.dev/skim/lockfile"
)

var express = []string{
	"@types/node@20.19.43",
	"accepts@1.3.8",
	"array-flatten@1.1.1",
	"body-parser@1.20.9",
	"bytes@3.1.2",
	"call-bind-apply-helpers@1.0.2",
	"call-bound@1.0.4",
	"chalk@5.6.2",
	"content-disposition@0.5.4",
	"content-type@1.0.5",
	"cookie@0.7.2",
	"cookie-signature@1.0.7",
	"debug@2.6.9",
	"depd@2.0.0",
	"destroy@1.2.0",
	"dunder-proto@1.0.1",
	"ee-first@1.1.1",
	"encodeurl@2.0.3",
	"es-define-property@1.0.1",
	"es-errors@1.3.0",
	"es-object-atoms@1.1.2",
	"escape-html@1.0.3",
	"etag@1.8.1",
	"express@4.22.3",
	"finalhandler@1.3.2",
	"forwarded@0.2.0",
	"fresh@0.5.2",
	"function-bind@1.1.2",
	"get-intrinsic@1.3.0",
	"get-proto@1.0.1",
	"gopd@1.2.0",
	"has-symbols@1.1.0",
	"hasown@2.0.4",
	"http-errors@2.0.1",
	"iconv-lite@0.4.24",
	"inherits@2.0.4",
	"ipaddr.js@1.9.1",
	"left-pad@1.3.0",
	"math-intrinsics@1.1.0",
	"media-typer@0.3.0",
	"merge-descriptors@1.0.3",
	"methods@1.1.2",
	"mime@1.6.0",
	"mime-db@1.52.0",
	"mime-types@2.1.35",
	"ms@2.0.0",
	"ms@2.1.3",
	"negotiator@0.6.3",
	"object-inspect@1.14.0",
	"on-finished@2.4.2",
	"parseurl@1.3.3",
	"path-to-regexp@0.1.13",
	"proxy-addr@2.0.8",
	"qs@6.16.2",
	"range-parser@1.2.1",
	"raw-body@2.5.3",
	"safe-buffer@5.2.1",
	"safer-buffer@2.1.2",
	"send@0.19.2",
	"serve-static@1.16.3",
	"setprototypeof@1.2.0",
	"side-channel@1.1.1",
	"side-channel-list@1.0.1",
	"side-channel-map@1.0.1",
	"side-channel-weakmap@1.0.2",
	"statuses@2.0.2",
	"toidentifier@1.0.1",
	"type-is@1.6.18",
	"undici-types@6.21.0",
	"unpipe@1.0.0",
	"utils-merge@1.0.1",
	"vary@1.1.2",
}

var aliased = []string{
	"is-number@7.0.0",
	"js-tokens@4.0.0",
	"left-pad@1.3.0",
	"lodash@4.17.21",
	"loose-envify@1.4.0",
	"react@18.3.1",
	"react-dom@18.3.1",
	"scheduler@0.23.2",
}

func readSample(t *testing.T, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func show(p lockfile.Package) string {
	s := p.Name + "@" + p.Version
	switch p.From {
	case lockfile.OtherRegistry:
		s += " from " + p.Registry
	case lockfile.NotRegistry:
		s += " not from a registry"
	}
	return s
}

func samePackages(t *testing.T, got []lockfile.Package, want []string) {
	t.Helper()
	shown := make([]string, 0, len(got))
	for _, p := range got {
		if p.Ecosystem != lockfile.NPM {
			t.Errorf("%s has ecosystem %q", show(p), p.Ecosystem)
		}
		shown = append(shown, show(p))
	}
	for _, s := range shown {
		if !slices.Contains(want, s) {
			t.Errorf("found %s, which is not in the list", s)
		}
	}
	for _, s := range want {
		if !slices.Contains(shown, s) {
			t.Errorf("did not find %s", s)
		}
	}
	if len(shown) != len(want) {
		t.Errorf("found %d packages, want %d", len(shown), len(want))
	}
	if !reflect.DeepEqual(got, lockfile.Finish(slices.Clone(got))) {
		t.Errorf("the packages are not as lockfile.Finish leaves them")
	}
}

func with(list []string, drop string, add ...string) []string {
	out := slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == drop })
	return append(out, add...)
}

func plainMessage(t *testing.T, err error) {
	t.Helper()
	msg := err.Error()
	if len(msg) > 300 {
		t.Errorf("the error is %d bytes long", len(msg))
	}
	for i := range len(msg) {
		if msg[i] < 0x20 || msg[i] >= 0x7f {
			t.Errorf("the error has byte %#x in it: %q", msg[i], msg)
			return
		}
	}
}

func TestSamples(t *testing.T) {
	tests := []struct {
		file        string
		version     int
		packages    []string
		notRegistry int

		aliases map[string]string
	}{
		{"v1-express.json", 1, express, 0, nil},
		{"v2-express.json", 2, express, 0, nil},
		{"v3-express.json", 3, express, 0, nil},
		{"v1-alias.json", 1, aliased, 0, map[string]string{"lodash": "my-alias"}},
		{"v2-alias.json", 2, aliased, 0, map[string]string{"lodash": "my-alias"}},
		{"v3-alias.json", 3, aliased, 0, map[string]string{"lodash": "my-alias"}},

		{"v1-git.json", 1, []string{"is-number@6.0.0"}, 1, nil},
		{"v2-git.json", 2, []string{"is-number@6.0.0"}, 1, nil},
		{"v3-git.json", 3, []string{"is-number@6.0.0"}, 1, nil},

		{"v1-workspaces.json", 1, []string{"is-number@7.0.0", "left-pad@1.3.0"}, 2, nil},
		{"v2-workspaces.json", 2, []string{"is-number@7.0.0", "left-pad@1.3.0"}, 2, nil},
		{"v3-workspaces.json", 3, []string{"is-number@7.0.0", "left-pad@1.3.0"}, 2, nil},
		{"v3-node-ipc.json", 3, with(express, "left-pad@1.3.0", "node-ipc@10.1.1"), 0, nil},
		{"v2-private-registry.json", 2, with(with(express,
			"@types/node@20.19.43", "@types/node@20.19.43 from npm.internal.example"),
			"undici-types@6.21.0", "undici-types@6.21.0 from npm.internal.example"), 0, nil},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			data := readSample(t, tc.file)
			res, err := Read(data)
			if err != nil {
				t.Fatal(err)
			}
			if want := fmt.Sprintf("package-lock.json, version %d", tc.version); res.Format != want {
				t.Errorf("Format is %q, want %q", res.Format, want)
			}
			samePackages(t, res.Packages, tc.packages)
			if res.NotRegistry != tc.notRegistry {
				t.Errorf("NotRegistry is %d, want %d", res.NotRegistry, tc.notRegistry)
			}
			if res.Unpinned != 0 {
				t.Errorf("Unpinned is %d, want 0", res.Unpinned)
			}

			lines := strings.Split(string(data), "\n")
			for _, p := range res.Packages {
				installed := p.Name
				if a, ok := tc.aliases[p.Name]; ok {
					installed = a
				}
				if p.Line < 1 || p.Line > len(lines) {
					t.Errorf("%s is on line %d, outside the file", show(p), p.Line)
					continue
				}
				key := strings.TrimSpace(lines[p.Line-1])
				if key != `"`+installed+`": {` && !strings.HasSuffix(key, `/node_modules/`+installed+`": {`) &&
					key != `"node_modules/`+installed+`": {` {
					t.Errorf("%s is on line %d, which is %q", show(p), p.Line, key)
				}
			}
		})
	}
}

func TestLines(t *testing.T) {
	tests := []struct {
		file string
		pkg  string
		line int
	}{
		{"v3-express.json", "express@4.22.3", 262},
		{"v3-express.json", "ms@2.0.0", 549},
		{"v3-express.json", "ms@2.1.3", 714},
		{"v1-express.json", "express@4.22.3", 165},
		{"v1-express.json", "ms@2.0.0", 349},
		{"v1-express.json", "ms@2.1.3", 446},
		{"v1-alias.json", "lodash@4.17.21", 32},

		{"v2-alias.json", "lodash@4.17.21", 59},
		{"v3-alias.json", "lodash@4.17.21", 59},
		{"v2-private-registry.json", "@types/node@20.19.43 from npm.internal.example", 18},
		{"v3-node-ipc.json", "node-ipc@10.1.1", 473},
	}
	for _, tc := range tests {
		res, err := Read(readSample(t, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(res.Packages, func(p lockfile.Package) bool { return show(p) == tc.pkg })
		if i < 0 {
			t.Errorf("%s: %s not found", tc.file, tc.pkg)
			continue
		}
		if got := res.Packages[i].Line; got != tc.line {
			t.Errorf("%s: %s is on line %d, want %d", tc.file, tc.pkg, got, tc.line)
		}
	}
}

func TestAddressedPackage(t *testing.T) {
	data := `{"lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://npm.internal.example/node-ipc/-/node-ipc-10.1.1.tgz"
    }
  }
}
`
	res, err := Read([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	want := []lockfile.Package{
		{Ecosystem: lockfile.NPM, Name: "lodash", Version: "4.17.21", From: lockfile.OtherRegistry, Registry: "npm.internal.example", Line: 3},
		{Ecosystem: lockfile.NPM, Name: "node-ipc", Version: "10.1.1", From: lockfile.OtherRegistry, Registry: "npm.internal.example", Line: 3},
	}
	if !reflect.DeepEqual(res.Packages, want) {
		t.Errorf("found %+v, want %+v", res.Packages, want)
	}
}

func TestSameBytesSameResult(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		kept := bytes.Clone(data)
		first, err := Read(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		second, err := Read(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if !reflect.DeepEqual(first, second) {
			t.Errorf("%s: two reads differ", file)
		}
		if !bytes.Equal(data, kept) {
			t.Errorf("%s: Read changed its input", file)
		}
	}
}

func v3(members string) string {
	return `{"name":"p","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"p","version":"1.0.0"}` +
		members + `}}`
}

func v1(tree string) string {
	return `{"name":"p","version":"1.0.0","lockfileVersion":1,"requires":true,"dependencies":{` + tree + `}}`
}

const packageJSON = `{
  "name": "w",
  "version": "1.0.0",
  "main": "index.js",
  "scripts": {
    "test": "echo \"Error: no test specified\" && exit 1"
  },
  "license": "ISC",
  "dependencies": {
    "express": "^4.22.3",
    "left-pad": "^1.3.0"
  }
}
`

func TestHostile(t *testing.T) {
	long := strings.Repeat("a", 10_000)
	tests := []struct {
		name string
		data string

		err         error
		packages    []string
		notRegistry int
		format      string
	}{
		{name: "empty", data: "", err: lockfile.ErrNotThisFormat},
		{name: "only white space", data: " \n\t ", err: lockfile.ErrNotThisFormat},
		{name: "null", data: "null", err: lockfile.ErrNotThisFormat},
		{name: "an array", data: "[]", err: lockfile.ErrNotThisFormat},
		{name: "a string", data: `"package-lock.json"`, err: lockfile.ErrNotThisFormat},
		{name: "a number", data: "3", err: lockfile.ErrNotThisFormat},
		{name: "binary", data: "\x00\xff\xfe\x01{", err: lockfile.ErrNotThisFormat},
		{name: "a package.json", data: packageJSON, err: lockfile.ErrNotThisFormat},
		{name: "an empty object", data: "{}", err: lockfile.ErrNotThisFormat},
		{name: "lockfileVersion null", data: `{"lockfileVersion":null,"packages":{}}`, err: lockfile.ErrNotThisFormat},

		{name: "truncated", data: v3(`,"node_modules/a":{"version":"1.0`)[:60], err: lockfile.ErrMalformed},
		{name: "truncated in a string", data: `{"lockfileVersion":3,"packages":{"node_modules/a`, err: lockfile.ErrMalformed},
		{name: "a raw newline in a string", data: v3(`,"node_modules/a` + "\n" + `":{"version":"1.0.0"}`), err: lockfile.ErrMalformed},
		{name: "bytes after the end", data: v3("") + " x", err: lockfile.ErrMalformed},
		{name: "a second object after the end", data: v3("") + "{}", err: lockfile.ErrMalformed},
		{name: "a closing bracket in place of a value", data: `{"lockfileVersion":3,"packages":]}`, err: lockfile.ErrMalformed},

		{name: "lockfileVersion a string", data: `{"lockfileVersion":"3","packages":{}}`, err: lockfile.ErrMalformed},
		{name: "lockfileVersion an object", data: `{"lockfileVersion":{"v":3},"packages":{}}`, err: lockfile.ErrMalformed},
		{
			name: "lockfileVersion 99 with packages is read", data: `{"lockfileVersion":99,"packages":{"node_modules/a":{"version":"1.0.0"}}}`,
			packages: []string{"a@1.0.0"}, format: "package-lock.json, version 99",
		},
		{name: "lockfileVersion 99 without packages", data: `{"lockfileVersion":99,"dependencies":{"a":{"version":"1.0.0"}}}`, err: lockfile.ErrNotThisFormat},
		{
			name: "lockfileVersion too large for a number", data: `{"lockfileVersion":1e400,"packages":{"node_modules/a":{"version":"1.0.0"}}}`,
			packages: []string{"a@1.0.0"}, format: "package-lock.json, of a version that is not a whole number",
		},
		{
			name: "lockfileVersion of many digits", data: `{"lockfileVersion":` + strings.Repeat("9", 5000) + `,"packages":{}}`,
			format: "package-lock.json, of a version that is not a whole number",
		},

		{name: "version 3 with only the tree reads the tree", data: `{"lockfileVersion":3,"dependencies":{"a":{"version":"1.0.0"}}}`, packages: []string{"a@1.0.0"}},
		{name: "version 3 with neither section", data: `{"lockfileVersion":3,"requires":true}`, err: lockfile.ErrMalformed},
		{name: "version 2 without packages reads the tree", data: `{"lockfileVersion":2,"dependencies":{"a":{"version":"1.0.0"}}}`, packages: []string{"a@1.0.0"}},
		{name: "version 1 with no dependencies", data: `{"name":"p","version":"1.0.0","lockfileVersion":1,"requires":true}`, format: "package-lock.json, version 1"},

		{
			name: "version 2 with a package only in the tree", data: `{"lockfileVersion":2,"packages":{"":{"name":"p"},"node_modules/a":{"version":"1.0.0"}},` +
				`"dependencies":{"a":{"version":"1.0.0"},"node-ipc":{"version":"10.1.1","resolved":"https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"}}}`,
			packages: []string{"a@1.0.0", "node-ipc@10.1.1"},
		},
		{
			name: "version 2 with a package only in packages", data: `{"lockfileVersion":2,"packages":{"":{"name":"p"},"node_modules/a":{"version":"1.0.0"},` +
				`"node_modules/node-ipc":{"version":"10.1.1"}},"dependencies":{"a":{"version":"1.0.0"}}}`,
			packages: []string{"a@1.0.0", "node-ipc@10.1.1"},
		},
		{
			name: "version 2 with one name at another version in each", data: `{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1.0.0"}},` +
				`"dependencies":{"a":{"version":"2.0.0"}}}`,
			packages: []string{"a@1.0.0", "a@2.0.0"},
		},
		{
			name: "version 2 with one git package in both is counted once", data: `{"lockfileVersion":2,"packages":{"node_modules/b":{"version":"1.0.0","resolved":"git+ssh://git@example.com/b.git#0"}},` +
				`"dependencies":{"b":{"version":"git+ssh://git@example.com/b.git#0"},"c":{"version":"github:u/c#1"}}}`,
			notRegistry: 2,
		},

		{
			name: "version 1 with packages reads both", data: `{"lockfileVersion":1,"packages":{"node_modules/a":{"version":"1.0.0"}},` +
				`"dependencies":{"b":{"version":"1.0.0"}}}`,
			packages: []string{"a@1.0.0", "b@1.0.0"},
		},
		{
			name: "version 99 with both reads both", data: `{"lockfileVersion":99,"packages":{"node_modules/a":{"version":"1.0.0"}},` +
				`"dependencies":{"b":{"version":"1.0.0"}}}`,
			packages: []string{"a@1.0.0", "b@1.0.0"}, format: "package-lock.json, version 99",
		},
		{name: "a broken tree beside packages", data: `{"lockfileVersion":2,"packages":{},"dependencies":{"a":{"version":1}}}`, err: lockfile.ErrMalformed},

		{name: "version a number", data: v3(`,"node_modules/a":{"version":1}`), err: lockfile.ErrMalformed},
		{name: "version an object", data: v3(`,"node_modules/a":{"version":{"v":"1.0.0"}}`), err: lockfile.ErrMalformed},
		{name: "version an array", data: v3(`,"node_modules/a":{"version":["1.0.0"]}`), err: lockfile.ErrMalformed},
		{name: "version a number in the tree", data: v1(`"a":{"version":1}`), err: lockfile.ErrMalformed},
		{name: "version an object in the tree", data: v1(`"a":{"version":{}}`), err: lockfile.ErrMalformed},
		{name: "version an array in the tree", data: v1(`"a":{"version":[]}`), err: lockfile.ErrMalformed},
		{name: "name a number", data: v3(`,"node_modules/a":{"name":1,"version":"1.0.0"}`), err: lockfile.ErrMalformed},
		{name: "resolved true", data: v3(`,"node_modules/a":{"version":"1.0.0","resolved":true}`), err: lockfile.ErrMalformed},
		{name: "link a string", data: v3(`,"node_modules/a":{"resolved":"packages/a","link":"true"}`), err: lockfile.ErrMalformed},
		{name: "a package that is a string", data: v3(`,"node_modules/a":"1.0.0"`), err: lockfile.ErrMalformed},
		{name: "a package that is an array", data: v3(`,"node_modules/a":[]`), err: lockfile.ErrMalformed},
		{name: "a package in the tree that is a string", data: v1(`"a":"1.0.0"`), err: lockfile.ErrMalformed},
		{name: "packages a string", data: `{"lockfileVersion":3,"packages":"node_modules/a"}`, err: lockfile.ErrMalformed},
		{name: "packages an array", data: `{"lockfileVersion":3,"packages":[]}`, err: lockfile.ErrMalformed},
		{name: "dependencies a string", data: `{"lockfileVersion":1,"dependencies":"a"}`, err: lockfile.ErrMalformed},
		{name: "nested dependencies an array", data: v1(`"a":{"version":"1.0.0","dependencies":[]}`), err: lockfile.ErrMalformed},

		{
			name: "a package that is null", data: v3(`,"node_modules/a":null,"node_modules/b":{"version":"2.0.0"}`),
			packages: []string{"b@2.0.0"},
		},
		{
			name: "fields that are null", data: v3(`,"node_modules/a":{"name":null,"version":"1.0.0","resolved":null,"link":null}`),
			packages: []string{"a@1.0.0"},
		},
		{name: "version null", data: v3(`,"node_modules/a":{"version":null}`)},
		{
			name: "packages null reads the tree", data: `{"lockfileVersion":2,"packages":null,"dependencies":{"a":{"version":"1.0.0"}}}`,
			packages: []string{"a@1.0.0"},
		},
		{
			name: "nulls in the tree", data: v1(`"a":null,"b":{"version":"1.0.0","resolved":null,"dependencies":null}`),
			packages: []string{"b@1.0.0"},
		},

		{name: "a package twice", data: v3(`,"node_modules/a":{"version":"10.1.1"},"node_modules/a":{"version":"1.0.0"}`), err: lockfile.ErrMalformed},
		{name: "a field twice", data: v3(`,"node_modules/a":{"version":"10.1.1","version":"1.0.0"}`), err: lockfile.ErrMalformed},
		{name: "packages twice", data: `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"10.1.1"}},"packages":{}}`, err: lockfile.ErrMalformed},
		{name: "lockfileVersion twice", data: `{"lockfileVersion":3,"lockfileVersion":1,"packages":{}}`, err: lockfile.ErrMalformed},
		{name: "a package twice in the tree", data: v1(`"a":{"version":"10.1.1"},"a":{"version":"1.0.0"}`), err: lockfile.ErrMalformed},
		{name: "a field twice in the tree", data: v1(`"a":{"version":"10.1.1","version":"1.0.0"}`), err: lockfile.ErrMalformed},

		{
			name: "a name of 10,000 characters", data: v3(`,"node_modules/` + long + `":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0"}`),
			packages: []string{"b@1.0.0"},
		},
		{
			name: "a name field of 10,000 characters", data: v3(`,"node_modules/a":{"name":"` + long + `","version":"1.0.0"}`),
		},
		{name: "a name of 10,000 characters in the tree", data: v1(`"` + long + `":{"version":"1.0.0"},"b":{"version":"1.0.0"}`), packages: []string{"b@1.0.0"}},
		{name: "a version of 10,000 characters", data: v3(`,"node_modules/a":{"version":"` + long + `"}`)},
		{
			name: "an escape sequence in a name", data: v3(`,"node_modules/a\u001b[31m":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0"}`),
			packages: []string{"b@1.0.0"},
		},
		{name: "a newline in a name", data: v3(`,"node_modules/a\nb":{"version":"1.0.0"}`)},
		{name: "a NUL in a name", data: v3(`,"node_modules/a\u0000":{"version":"1.0.0"}`)},
		{name: "an escape sequence in a name field", data: v3(`,"node_modules/a":{"name":"lodash\u001b[2J","version":"1.0.0"}`)},
		{name: "an escape sequence in a version", data: v3(`,"node_modules/a":{"version":"1.0.0\u001b[31m"}`)},
		{name: "an escape sequence in a name in the tree", data: v1(`"a\u001b]0;x\u0007":{"version":"1.0.0"},"b":{"version":"1.0.0"}`), packages: []string{"b@1.0.0"}},
		{name: "a NUL in a version in the tree", data: v1(`"a":{"version":"1.0.0\u0000"}`)},
		{name: "a space in a name", data: v3(`,"node_modules/a b":{"version":"1.0.0"}`)},
		{name: "a name that is not UTF-8", data: v3(`,"node_modules/a` + "\xff" + `":{"version":"1.0.0"}`)},
		{name: "a name that is not ASCII", data: v3(`,"node_modules/lod\u0430sh":{"version":"1.0.0"}`)},
		{name: "a package with no version and no address", data: v3(`,"node_modules/a":{"dev":true}`)},
		{
			name: "a package with no version is the one its address names", data: v3(`,"node_modules/a":{"resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"}`),
			packages: []string{"a@1.0.0"},
		},

		{
			name: "keys spelled as other paths",
			data: v3(`,"./node_modules/a/.":{"version":"1.0.0"},"node_modules//b":{"version":"1.0.0"},"x/../node_modules/c":{"version":"1.0.0"},` +
				`"node_modules\\d":{"version":"1.0.0"},"node_modules\\@s\\e":{"version":"1.0.0"},"node_modules/f/":{"version":"1.0.0"}`),
			packages: []string{"a@1.0.0", "b@1.0.0", "c@1.0.0", "d@1.0.0", "@s/e@1.0.0", "f@1.0.0"},
		},
		{
			name: "a folder inside a package is named for its last folder", data: v3(`,"node_modules/a/b":{"version":"1.0.0"}`),
			packages: []string{"b@1.0.0"},
		},
		{name: "a key that leaves node_modules is a folder", data: v3(`,"node_modules/../evil":{"version":"1.0.0"}`), notRegistry: 1},
		{name: "a folder whose name ends in node_modules is a folder", data: v3(`,"xnode_modules/y":{"version":"1.0.0"}`), notRegistry: 1},
		{
			name: "a byte order mark first", data: "\ufeff" + v3(`,"node_modules/a":{"version":"1.0.0"}`),
			packages: []string{"a@1.0.0"},
		},

		{
			name: "an address that names another package", data: v3(`,"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"}`),
			packages: []string{"lodash@4.17.21", "node-ipc@10.1.1"},
		},
		{
			name: "an address that names another package in the tree", data: v1(`"lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"}`),
			packages: []string{"lodash@4.17.21", "node-ipc@10.1.1"},
		},
		{
			name: "an address that names another version", data: v3(`,"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-2.0.0.tgz"}`),
			packages: []string{"a@1.0.0", "a@2.0.0"},
		},
		{
			name:     "an address of a private registry that names another package",
			data:     v3(`,"node_modules/lodash":{"version":"4.17.21","resolved":"https://npm.internal.example/node-ipc/-/node-ipc-10.1.1.tgz"}`),
			packages: []string{"lodash@4.17.21 from npm.internal.example", "node-ipc@10.1.1 from npm.internal.example"},
		},
		{
			name: "an alias is one package", data: v3(`,"node_modules/x":{"name":"lodash","version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}`),
			packages: []string{"lodash@4.17.21"},
		},
		{
			name: "an alias in the tree is one package", data: v1(`"x":{"version":"npm:lodash@4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}`),
			packages: []string{"lodash@4.17.21"},
		},
		{
			name: "an alias whose address names another package", data: v1(`"x":{"version":"npm:lodash@4.17.21","resolved":"https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"}`),
			packages: []string{"lodash@4.17.21", "node-ipc@10.1.1"},
		},
		{
			name: "an address that cannot be read: another host's stands, the public registry's is counted",
			data: v3(`,"node_modules/lodash":{"version":"4.17.21","resolved":"https://example.com/downloads/node-ipc-10.1.1.tgz"},` +
				`"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/node-ipc-10.1.1.tgz"},` +
				`"node_modules/b":{"version":"1.0.0","resolved":"git+https://example.com/node-ipc/-/node-ipc-10.1.1.tgz"}`),
			packages: []string{"lodash@4.17.21 from example.com"}, notRegistry: 2,
		},
		{
			name: "an address spelled to hide what it names is read as a package manager reads it",
			data: v3(`,"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/node-ipc/-/node%2Dipc-10.1.1.tgz"},` +
				`"node_modules/a":{"version":"1.0.0","resolved":"HTTPS://registry.npmjs.org/node-ipc\\-\\node-ipc-10.1.2.tgz"}`),
			packages: []string{"lodash@4.17.21", "node-ipc@10.1.1", "a@1.0.0", "node-ipc@10.1.2"},
		},
		{
			name: "an address in place of a version, and a registry's archive in resolved",
			data: v1(`"x":{"version":"https://registry.npmjs.org/x/-/x-1.0.0.tgz","resolved":"https://registry.npmjs.org/x/-/x-1.0.0.tgz"},` +
				`"y":{"version":"file:y","resolved":"https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"}`),
			packages: []string{"x@1.0.0", "node-ipc@10.1.1"},
		},
		{
			name: "an archive's address with a host that is not plain", data: v3(`,"node_modules/a":{"version":"1.0.0","resolved":"https://\u001b/node-ipc/-/node-ipc-10.1.1.tgz"}`),
			notRegistry: 1,
		},

		{
			name: "an alias in packages", data: v3(`,"node_modules/x":{"name":"@scope/real","version":"1.2.3"}`),
			packages: []string{"@scope/real@1.2.3"},
		},
		{
			name: "a scoped alias in the tree", data: v1(`"x":{"version":"npm:@scope/real@1.2.3","resolved":"https://registry.npmjs.org/@scope/real/-/real-1.2.3.tgz"}`),
			packages: []string{"@scope/real@1.2.3"},
		},
		{name: "an alias with no version", data: v1(`"x":{"version":"npm:real"}`)},
		{name: "an alias with no name", data: v1(`"x":{"version":"npm:@1.0.0"}`)},
		{
			name: "a link to a folder with no key of its own", data: v3(`,"node_modules/a":{"resolved":"../elsewhere","link":true}`),
			notRegistry: 1,
		},
		{
			name: "a link and its folder are one", data: v3(`,"node_modules/a":{"resolved":"packages/a","link":true},"packages/a":{"name":"a","version":"1.0.0"}`),
			notRegistry: 1,
		},
		{
			name: "a folder's own node_modules", data: v3(`,"packages/a":{"name":"a","version":"1.0.0"},"packages/a/node_modules/x":{"version":"2.0.0"}`),
			packages: []string{"x@2.0.0"}, notRegistry: 1,
		},
		{
			name: "addresses in place of versions in the tree",
			data: v1(`"a":{"version":"file:packages/a"},"b":{"version":"github:user/b#abc"},"c":{"version":"https://example.com/c-1.0.0.tgz"},` +
				`"d":{"version":"git+https://example.com/d.git#0"},"e":{"version":"1.0.0"}`),
			packages: []string{"e@1.0.0"}, notRegistry: 4,
		},
		{
			name: "addresses in resolved",
			data: v3(`,"node_modules/a":{"version":"1.0.0","resolved":"git+ssh://git@github.com/u/a.git#0"},` +
				`"node_modules/b":{"version":"1.0.0","resolved":"file:b-1.0.0.tgz"},` +
				`"node_modules/c":{"version":"1.0.0","resolved":"github:u/c"},` +
				`"node_modules/d":{"version":"1.0.0","resolved":"https://\u001b[31m/d-1.0.0.tgz"}`),
			notRegistry: 4,
		},
		{
			name:     "a registry with a name and password in its address",
			data:     v3(`,"node_modules/a":{"version":"1.0.0","resolved":"https://user:secret@npm.internal.example/a/-/a-1.0.0.tgz"}`),
			packages: []string{"a@1.0.0 from npm.internal.example"},
		},
		{
			name: "bundled, dev, optional and peer packages are all returned",
			data: v3(`,"node_modules/a":{"version":"1.0.0","dev":true},"node_modules/b":{"version":"1.0.0","optional":true},` +
				`"node_modules/c":{"version":"1.0.0","peer":true},"node_modules/c/node_modules/d":{"version":"1.0.0","inBundle":true}`),
			packages: []string{"a@1.0.0", "b@1.0.0", "c@1.0.0", "d@1.0.0"},
		},
		{
			name: "bundled packages in the tree are returned", data: v1(`"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0","bundled":true}}}`),
			packages: []string{"a@1.0.0", "b@2.0.0"},
		},
		{
			name: "one name at two versions is two packages", data: v1(`"ms":{"version":"2.0.0"},"send":{"version":"0.19.2","dependencies":{"ms":{"version":"2.1.3"}}}`),
			packages: []string{"ms@2.0.0", "ms@2.1.3", "send@0.19.2"},
		},
		{
			name: "one name at one version in two places is one package", data: v3(`,"node_modules/ms":{"version":"2.1.3"},"node_modules/a/node_modules/ms":{"version":"2.1.3"}`),
			packages: []string{"ms@2.1.3"},
		},
		{
			name: "a huge number in a field Skim does not read", data: v3(`,"node_modules/a":{"version":"1.0.0","size":1e999999}`),
			packages: []string{"a@1.0.0"},
		},
		{
			name: "fields Skim does not read, of any shape", data: v3(`,"node_modules/a":{"version":"1.0.0","x":[[{"y":[null,true,1.5,"z"]}]],"w":{}}`),
			packages: []string{"a@1.0.0"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Read([]byte(tc.data))
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("error %v, want %v", err, tc.err)
				}
				plainMessage(t, err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			samePackages(t, res.Packages, tc.packages)
			if res.NotRegistry != tc.notRegistry {
				t.Errorf("NotRegistry is %d, want %d", res.NotRegistry, tc.notRegistry)
			}
			if tc.format != "" && res.Format != tc.format {
				t.Errorf("Format is %q, want %q", res.Format, tc.format)
			}
		})
	}
}

func deepTree(n int) []byte {
	return []byte(`{"lockfileVersion":1,"dependencies":` +
		strings.Repeat(`{"a":{"version":"1.0.0","dependencies":`, n) + `{}` + strings.Repeat(`}}`, n) + `}`)
}

func members(prefix string, n int) string {
	list := make([]string, n)
	for i := range n {
		list[i] = `"` + prefix + strconv.Itoa(i) + `":{"version":"1.0.0"}`
	}
	return strings.Join(list, ",")
}

func TestLimits(t *testing.T) {
	brackets := bytes.Repeat([]byte{'['}, 5<<20)
	tests := []struct {
		name string
		data []byte
		err  error

		packages int
	}{
		{name: "over MaxFile", data: bytes.Repeat([]byte{' '}, lockfile.MaxFile+1), err: lockfile.ErrTooLarge},
		{name: "5 MB of [", data: brackets, err: lockfile.ErrNotThisFormat},
		{name: "5 MB of [ in an object", data: append([]byte(`{"x":`), brackets...), err: lockfile.ErrTooLarge},
		{name: "5 MB of [ in a package", data: append([]byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","x":`), brackets...), err: lockfile.ErrTooLarge},
		{name: "a tree 10,000 deep", data: deepTree(10_000), err: lockfile.ErrTooLarge},

		{name: "a tree as deep as MaxDepth allows", data: deepTree(lockfile.MaxDepth/2 - 1), packages: 1},
		{name: "a tree one deeper", data: deepTree(lockfile.MaxDepth / 2), err: lockfile.ErrTooLarge},
		{name: "MaxPackages packages", data: []byte(`{"lockfileVersion":3,"packages":{` + members("node_modules/p", lockfile.MaxPackages) + `}}`), packages: lockfile.MaxPackages},
		{name: "more than MaxPackages packages", data: []byte(`{"lockfileVersion":3,"packages":{` + members("node_modules/p", lockfile.MaxPackages+1) + `}}`), err: lockfile.ErrTooLarge},
		{name: "a tree of more than MaxPackages packages", data: []byte(v1(members("p", lockfile.MaxPackages+1))), err: lockfile.ErrTooLarge},

		{
			name: "two sections of more than MaxPackages packages together",
			data: []byte(`{"lockfileVersion":2,"packages":{` + members("node_modules/p", lockfile.MaxPackages/2+1) +
				`},"dependencies":{` + members("q", lockfile.MaxPackages/2) + `}}`),
			err: lockfile.ErrTooLarge,
		},
		{
			name: "two sections of MaxPackages packages together",
			data: []byte(`{"lockfileVersion":2,"packages":{` + members("node_modules/p", lockfile.MaxPackages/2) +
				`},"dependencies":{` + members("q", lockfile.MaxPackages/2) + `}}`),
			packages: lockfile.MaxPackages,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Read(tc.data)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("error %v, want %v", err, tc.err)
				}
				plainMessage(t, err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Packages) != tc.packages {
				t.Errorf("found %d packages, want %d", len(res.Packages), tc.packages)
			}
		})
	}
}

func TestTruncated(t *testing.T) {
	for _, file := range []string{"v1-express.json", "v2-git.json", "v3-workspaces.json"} {
		data := readSample(t, file)

		for end := 1; end < len(data)-2; end += 7 {
			_, err := Read(data[:end])
			if !errors.Is(err, lockfile.ErrMalformed) {
				t.Fatalf("%s cut at %d: error %v, want %v", file, end, err, lockfile.ErrMalformed)
			}
		}
	}
}
