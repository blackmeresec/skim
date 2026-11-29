package pnpmlock

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"blackmere.dev/skim/lockfile"
)

var (
	expressPackages = []string{
		"@types/node@20.19.43", "accepts@1.3.8", "array-flatten@1.1.1", "body-parser@1.20.9",
		"bytes@3.1.2", "call-bind-apply-helpers@1.0.2", "call-bound@1.0.4", "chalk@5.6.2",
		"content-disposition@0.5.4", "content-type@1.0.5", "cookie-signature@1.0.7", "cookie@0.7.2",
		"debug@2.6.9", "depd@2.0.0", "destroy@1.2.0", "dunder-proto@1.0.1",
		"ee-first@1.1.1", "encodeurl@2.0.3", "es-define-property@1.0.1", "es-errors@1.3.0",
		"es-object-atoms@1.1.2", "escape-html@1.0.3", "etag@1.8.1", "express@4.22.3",
		"finalhandler@1.3.2", "forwarded@0.2.0", "fresh@0.5.2", "function-bind@1.1.2",
		"get-intrinsic@1.3.0", "get-proto@1.0.1", "gopd@1.2.0", "has-symbols@1.1.0",
		"hasown@2.0.4", "http-errors@2.0.1", "iconv-lite@0.4.24", "inherits@2.0.4",
		"ipaddr.js@1.9.1", "js-tokens@4.0.0", "loose-envify@1.4.0", "math-intrinsics@1.1.0",
		"media-typer@0.3.0", "merge-descriptors@1.0.3", "methods@1.1.2", "mime-db@1.52.0",
		"mime-types@2.1.35", "mime@1.6.0", "ms@2.0.0", "ms@2.1.3",
		"negotiator@0.6.3", "object-inspect@1.14.0", "on-finished@2.4.2", "parseurl@1.3.3",
		"path-to-regexp@0.1.13", "proxy-addr@2.0.8", "qs@6.16.2", "range-parser@1.2.1",
		"raw-body@2.5.3", "react-dom@18.3.1", "react@18.3.1", "safe-buffer@5.2.1",
		"safer-buffer@2.1.2", "scheduler@0.23.2", "send@0.19.2", "serve-static@1.16.3",
		"setprototypeof@1.2.0", "side-channel-list@1.0.1", "side-channel-map@1.0.1", "side-channel-weakmap@1.0.2",
		"side-channel@1.1.1", "statuses@2.0.2", "toidentifier@1.0.1", "type-is@1.6.18",
		"undici-types@6.21.0", "unpipe@1.0.0", "utils-merge@1.0.1", "vary@1.1.2",
	}
	peersPackages = []string{
		"@babel/code-frame@7.29.7", "@babel/helper-validator-identifier@7.29.7", "@babel/runtime@7.29.15", "@testing-library/dom@9.3.4",
		"@testing-library/react@14.3.1", "@types/aria-query@5.0.4", "@types/prop-types@15.7.15", "@types/react-dom@18.3.7",
		"@types/react@18.3.32", "ansi-regex@5.0.1", "ansi-styles@4.3.0", "ansi-styles@5.2.0",
		"aria-query@5.1.3", "array-buffer-byte-length@1.0.2", "available-typed-arrays@1.0.7", "call-bind-apply-helpers@1.0.2",
		"call-bind@1.0.9", "call-bound@1.0.4", "chalk@4.1.2", "color-convert@2.0.1",
		"color-name@1.1.4", "csstype@3.2.4", "deep-equal@2.2.3", "define-data-property@1.1.4",
		"define-properties@1.2.1", "dom-accessibility-api@0.5.16", "dunder-proto@1.0.1", "es-define-property@1.0.1",
		"es-errors@1.3.0", "es-get-iterator@1.1.3", "es-object-atoms@1.1.2", "for-each@0.3.5",
		"function-bind@1.1.2", "functions-have-names@1.2.3", "get-intrinsic@1.3.0", "get-proto@1.0.1",
		"gopd@1.2.0", "has-bigints@1.1.0", "has-flag@4.0.0", "has-property-descriptors@1.0.2",
		"has-symbols@1.1.0", "has-tostringtag@1.0.2", "hasown@2.0.4", "internal-slot@1.1.0",
		"is-arguments@1.2.0", "is-array-buffer@3.0.5", "is-bigint@1.1.0", "is-boolean-object@1.2.2",
		"is-callable@1.2.7", "is-date-object@1.1.0", "is-map@2.0.3", "is-number-object@1.1.1",
		"is-regex@1.2.1", "is-set@2.0.3", "is-shared-array-buffer@1.0.4", "is-string@1.1.1",
		"is-symbol@1.1.1", "is-weakmap@2.0.2", "is-weakset@2.0.4", "isarray@2.0.5",
		"js-tokens@4.0.0", "loose-envify@1.4.0", "lz-string@1.5.0", "math-intrinsics@1.1.0",
		"object-inspect@1.14.0", "object-is@1.1.6", "object-keys@1.1.1", "object.assign@4.1.7",
		"picocolors@1.1.1", "possible-typed-array-names@1.1.0", "pretty-format@27.5.1", "react-dom@18.3.1",
		"react-is@17.0.2", "react@18.3.1", "regexp.prototype.flags@1.5.4", "safe-regex-test@1.1.0",
		"scheduler@0.23.2", "set-function-length@1.2.2", "set-function-name@2.0.2", "side-channel-list@1.0.1",
		"side-channel-map@1.0.1", "side-channel-weakmap@1.0.2", "side-channel@1.1.1", "stop-iteration-iterator@1.1.0",
		"supports-color@7.2.0", "which-boxed-primitive@1.1.1", "which-collection@1.0.2", "which-typed-array@1.1.24",
	}

	envPackages = []string{
		"@pnpm/exe.android-arm64@12.23.0", "@pnpm/exe.android-x64@12.23.0", "@pnpm/exe.darwin-arm64@12.23.0",
		"@pnpm/exe.darwin-x64@12.23.0", "@pnpm/exe.freebsd-x64@12.23.0", "@pnpm/exe.linux-arm64-musl@12.23.0",
		"@pnpm/exe.linux-arm64@12.23.0", "@pnpm/exe.linux-loong64@12.23.0", "@pnpm/exe.linux-ppc64@12.23.0",
		"@pnpm/exe.linux-riscv64@12.23.0", "@pnpm/exe.linux-s390x@12.23.0", "@pnpm/exe.linux-x64-musl@12.23.0",
		"@pnpm/exe.linux-x64@12.23.0", "@pnpm/exe.netbsd-x64@12.23.0", "@pnpm/exe.win32-arm64@12.23.0",
		"@pnpm/exe.win32-x64@12.23.0", "pnpm@12.23.0",
	}
	workspacePackages = []string{"chalk@5.6.2", "is-number@7.0.0", "ms@2.1.3"}
	aliasPackages     = []string{"@types/ms@0.7.34", "lodash@4.17.21", "ms@2.1.3"}
	githubPackages    = []string{"chalk@5.6.2", "ms@2.1.2"}
	gitPackages       = []string{"ms@2.1.3"}
)

func without(list []string, drop ...string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return slices.Contains(drop, s) })
}

func TestSamples(t *testing.T) {
	cases := []struct {
		file        string
		format      string
		packages    []string
		notRegistry int
	}{
		{"v5.3-express.yaml", "pnpm-lock.yaml, version 5.3", expressPackages, 0},
		{"v5.4-express.yaml", "pnpm-lock.yaml, version 5.4", expressPackages, 0},
		{"v6-express.yaml", "pnpm-lock.yaml, version 6.0", expressPackages, 0},
		{"v9-express.yaml", "pnpm-lock.yaml, version 9.0", expressPackages, 0},

		{"v5.4-peers.yaml", "pnpm-lock.yaml, version 5.4", without(peersPackages, "@types/prop-types@15.7.15", "@types/react@18.3.32", "csstype@3.2.4"), 0},
		{"v6-peers.yaml", "pnpm-lock.yaml, version 6.0", peersPackages, 0},
		{"v9-peers.yaml", "pnpm-lock.yaml, version 9.0", peersPackages, 0},

		{"v5.4-workspace.yaml", "pnpm-lock.yaml, version 5.4", workspacePackages, 3},
		{"v6-workspace.yaml", "pnpm-lock.yaml, version 6.0", workspacePackages, 3},
		{"v9-workspace.yaml", "pnpm-lock.yaml, version 9.0", workspacePackages, 3},

		{"v5.4-alias.yaml", "pnpm-lock.yaml, version 5.4", aliasPackages, 0},
		{"v6-alias.yaml", "pnpm-lock.yaml, version 6.0", aliasPackages, 0},
		{"v9-alias.yaml", "pnpm-lock.yaml, version 9.0", aliasPackages, 0},

		{"v5.4-github.yaml", "pnpm-lock.yaml, version 5.4", githubPackages, 1},
		{"v6-github.yaml", "pnpm-lock.yaml, version 6.0", githubPackages, 1},
		{"v9-github.yaml", "pnpm-lock.yaml, version 9.0", githubPackages, 1},
		{"v9-pnpm12-github.yaml", "pnpm-lock.yaml, version 9.0", githubPackages, 1},

		{"v5.4-git.yaml", "pnpm-lock.yaml, version 5.4", gitPackages, 1},
		{"v6-git.yaml", "pnpm-lock.yaml, version 6.0", gitPackages, 1},
		{"v9-git.yaml", "pnpm-lock.yaml, version 9.0", gitPackages, 1},

		{"v6-nodeps.yaml", "pnpm-lock.yaml, version 6.0", nil, 0},
		{"v9-pnpm12-nodeps.yaml", "pnpm-lock.yaml, version 9.0", nil, 0},

		{"v9-pnpm12-env.yaml", "pnpm-lock.yaml, version 9.0, with an env lockfile", append(slices.Clone(envPackages), "ms@2.1.3"), 0},

		{"v9-pnpm12-named-registry.yaml", "pnpm-lock.yaml, version 9.0", []string{"chalk@5.6.2", "is-number@7.0.0", "ms@2.1.3"}, 0},

		{"v9-pnpm12-runtime-jsr.yaml", "pnpm-lock.yaml, version 9.0", []string{"@jsr/std__path@1.0.8 from npm.jsr.io", "ms@2.1.3"}, 1},

		{"v9-node-ipc.yaml", "pnpm-lock.yaml, version 9.0", append(slices.Clone(aliasPackages), "node-ipc@10.1.1"), 0},
		{"v5.4-private-registry.yaml", "pnpm-lock.yaml, version 5.4", []string{"@types/ms@0.7.34 from npm.corp.example:8443", "lodash@4.17.21", "ms@2.1.3 from npm.corp.example"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			data := sample(t, tc.file)
			res := mustRead(t, data)
			if res.Format != tc.format {
				t.Errorf("Format = %q, want %q", res.Format, tc.format)
			}
			if res.NotRegistry != tc.notRegistry {
				t.Errorf("NotRegistry = %d, want %d", res.NotRegistry, tc.notRegistry)
			}
			samePackages(t, res, tc.packages)
			checkLines(t, data, res.Packages)
			if again := mustRead(t, data); !reflect.DeepEqual(again, res) {
				t.Errorf("a second Read of the same bytes gave another Result")
			}
		})
	}
}

func TestSamplesAsWindowsWritesThem(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no samples in testdata")
	}
	for _, file := range files {
		data := sample(t, filepath.Base(file))
		want, wantErr := Read(data)
		crlf := bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))
		for name, changed := range map[string][]byte{
			"CRLF":     crlf,
			"BOM":      append([]byte("\xef\xbb\xbf"), data...),
			"BOM+CRLF": append([]byte("\xef\xbb\xbf"), crlf...),
		} {
			got, err := Read(changed)
			if !reflect.DeepEqual(got, want) || fmt.Sprint(err) != fmt.Sprint(wantErr) {
				t.Errorf("%s with %s: %+v, %v; want %+v, %v", file, name, got, err, want, wantErr)
			}
		}
	}
}

func TestExperimentalFormatRefused(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "v13-*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 6 {
		t.Fatalf("%d samples of format 13, want 6", len(files))
	}
	inputs := map[string][]byte{"in block style": []byte("lockfileVersion: '13.0'\n")}
	for _, file := range files {
		inputs[file] = sample(t, filepath.Base(file))
	}
	for name, data := range inputs {
		res, err := Read(data)
		if !errors.Is(err, lockfile.ErrNotThisFormat) || !strings.Contains(err.Error(), "experimental") {
			t.Errorf("%s: %+v, %v; want it refused as pnpm's experimental format", name, res, err)
		}
	}
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustRead(t *testing.T, data []byte) lockfile.Result {
	t.Helper()
	res, err := Read(data)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return res
}

func render(p lockfile.Package) string {
	s := p.Name + "@" + p.Version
	switch p.From {
	case lockfile.OtherRegistry:
		s += " from " + p.Registry
	case lockfile.NotRegistry:
		s += " not from a registry"
	}
	if p.Ecosystem != lockfile.NPM {
		s += " in " + p.Ecosystem
	}
	return s
}

func samePackages(t *testing.T, res lockfile.Result, want []string) {
	t.Helper()
	got := make([]string, 0, len(res.Packages))
	for _, p := range res.Packages {
		got = append(got, render(p))
	}
	slices.Sort(got)
	want = slices.Clone(want)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("packages:\n got  %q\n want %q", got, want)
	}
}

func checkLines(t *testing.T, data []byte, packages []lockfile.Package) {
	t.Helper()
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for _, p := range packages {
		if p.Line < 1 || p.Line > len(lines) {
			t.Errorf("%s: Line %d is not a line of the file", render(p), p.Line)
			continue
		}
		line := strings.TrimSpace(lines[p.Line-1])
		isKey := strings.HasSuffix(line, ":") || strings.HasPrefix(line, "? ")
		if !isKey || !strings.Contains(line, p.Name) || !strings.Contains(line, p.Version) {
			t.Errorf("%s: Line %d is %q, not its key", render(p), p.Line, line)
		}
	}
}
