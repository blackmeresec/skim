package yarnlock

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"blackmere.dev/skim/lockfile"
)

const classicFormatWords = "yarn.lock, version 1 (yarn classic)"

func berryFormatWords(version int) string {
	return fmt.Sprintf("yarn.lock, version %d (yarn berry)", version)
}

type row struct {
	name, version string
	line          int
}

func public(rows ...row) []lockfile.Package {
	out := make([]lockfile.Package, 0, len(rows))
	for _, r := range rows {
		out = append(out, lockfile.Package{Ecosystem: lockfile.NPM, Name: r.name, Version: r.version, From: lockfile.Public, Line: r.line})
	}
	return lockfile.Finish(out)
}

func sample(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func same(t *testing.T, got, want lockfile.Result) {
	t.Helper()
	if got.Format != want.Format {
		t.Errorf("Format = %q, want %q", got.Format, want.Format)
	}
	if got.NotRegistry != want.NotRegistry {
		t.Errorf("NotRegistry = %d, want %d", got.NotRegistry, want.NotRegistry)
	}
	if got.Unpinned != 0 {
		t.Errorf("Unpinned = %d, want 0", got.Unpinned)
	}
	if slices.Equal(got.Packages, want.Packages) {
		return
	}
	t.Errorf("got %d packages, want %d", len(got.Packages), len(want.Packages))
	for i := range max(len(got.Packages), len(want.Packages)) {
		var g, w lockfile.Package
		if i < len(got.Packages) {
			g = got.Packages[i]
		}
		if i < len(want.Packages) {
			w = want.Packages[i]
		}
		if g != w {
			t.Errorf("package %d:\n got  %+v\n want %+v", i, g, w)
		}
	}
}

var classicExpress = public(
	row{"@types/node", "20.19.43", 5},
	row{"accepts", "1.3.8", 12},
	row{"array-flatten", "1.1.1", 20},
	row{"body-parser", "1.20.9", 25},
	row{"bytes", "3.1.2", 43},
	row{"call-bind-apply-helpers", "1.0.2", 48},
	row{"call-bound", "1.0.4", 56},
	row{"chalk", "5.6.2", 64},
	row{"content-disposition", "0.5.4", 69},
	row{"content-type", "1.0.5", 76},
	row{"cookie", "0.7.2", 86},
	row{"cookie-signature", "1.0.7", 81},
	row{"debug", "2.6.9", 91},
	row{"depd", "2.0.0", 98},
	row{"destroy", "1.2.0", 103},
	row{"dunder-proto", "1.0.1", 108},
	row{"ee-first", "1.1.1", 117},
	row{"encodeurl", "2.0.3", 122},
	row{"es-define-property", "1.0.1", 127},
	row{"es-errors", "1.3.0", 132},
	row{"es-object-atoms", "1.1.2", 137},
	row{"escape-html", "1.0.3", 144},
	row{"etag", "1.8.1", 149},
	row{"express", "4.22.3", 154},
	row{"finalhandler", "1.3.2", 191},
	row{"forwarded", "0.2.0", 204},
	row{"fresh", "0.5.2", 209},
	row{"function-bind", "1.1.2", 214},
	row{"get-intrinsic", "1.3.0", 219},
	row{"get-proto", "1.0.1", 235},
	row{"gopd", "1.2.0", 243},
	row{"has-symbols", "1.1.0", 248},
	row{"hasown", "2.0.4", 253},
	row{"http-errors", "2.0.1", 260},
	row{"iconv-lite", "0.4.24", 271},
	row{"inherits", "2.0.4", 278},
	row{"ipaddr.js", "1.9.1", 283},
	row{"math-intrinsics", "1.1.0", 288},
	row{"media-typer", "0.3.0", 293},
	row{"merge-descriptors", "1.0.3", 298},
	row{"methods", "1.1.2", 303},
	row{"mime", "1.6.0", 320},
	row{"mime-db", "1.52.0", 308},
	row{"mime-types", "2.1.35", 313},
	row{"ms", "2.0.0", 325},
	row{"ms", "2.1.3", 330},
	row{"negotiator", "0.6.3", 335},
	row{"object-inspect", "1.14.0", 340},
	row{"on-finished", "2.4.2", 345},
	row{"parseurl", "1.3.3", 352},
	row{"path-to-regexp", "0.1.13", 357},
	row{"proxy-addr", "2.0.8", 362},
	row{"qs", "6.16.2", 370},
	row{"range-parser", "1.2.1", 378},
	row{"raw-body", "2.5.3", 383},
	row{"safe-buffer", "5.2.1", 393},
	row{"safer-buffer", "2.1.2", 398},
	row{"send", "0.19.2", 403},
	row{"serve-static", "1.16.3", 422},
	row{"setprototypeof", "1.2.0", 432},
	row{"side-channel", "1.1.1", 466},
	row{"side-channel-list", "1.0.1", 437},
	row{"side-channel-map", "1.0.1", 445},
	row{"side-channel-weakmap", "1.0.2", 455},
	row{"statuses", "2.0.2", 477},
	row{"toidentifier", "1.0.1", 482},
	row{"type-is", "1.6.18", 487},
	row{"undici-types", "6.21.0", 495},
	row{"unpipe", "1.0.0", 500},
	row{"utils-merge", "1.0.1", 505},
	row{"vary", "1.1.2", 510},
)

var berryExpress = public(
	row{"@types/node", "20.19.43", 8},
	row{"accepts", "1.3.8", 17},
	row{"array-flatten", "1.1.1", 27},
	row{"async-function", "1.0.0", 34},
	row{"async-generator-function", "1.0.0", 41},
	row{"body-parser", "1.20.9", 48},
	row{"bytes", "3.1.2", 68},
	row{"call-bind-apply-helpers", "1.0.2", 75},
	row{"call-bound", "1.0.4", 85},
	row{"chalk", "5.6.2", 95},
	row{"content-disposition", "0.5.4", 102},
	row{"content-type", "1.0.5", 111},
	row{"cookie", "0.7.2", 125},
	row{"cookie-signature", "1.0.7", 118},
	row{"debug", "2.6.9", 132},
	row{"depd", "2.0.0", 141},
	row{"destroy", "1.2.0", 148},
	row{"dunder-proto", "1.0.1", 155},
	row{"ee-first", "1.1.1", 166},
	row{"encodeurl", "2.0.3", 173},
	row{"es-define-property", "1.0.1", 180},
	row{"es-errors", "1.3.0", 187},
	row{"es-object-atoms", "1.1.2", 194},
	row{"escape-html", "1.0.3", 203},
	row{"etag", "1.8.1", 210},
	row{"express", "4.22.3", 217},
	row{"finalhandler", "1.3.2", 256},
	row{"forwarded", "0.2.0", 271},
	row{"fresh", "0.5.2", 278},
	row{"function-bind", "1.1.2", 285},
	row{"generator-function", "2.0.1", 292},
	row{"get-intrinsic", "1.3.1", 299},
	row{"get-proto", "1.0.1", 320},
	row{"gopd", "1.2.0", 330},
	row{"has-symbols", "1.1.0", 337},
	row{"hasown", "2.0.4", 344},
	row{"http-errors", "2.0.1", 353},
	row{"iconv-lite", "0.4.24", 366},
	row{"inherits", "2.0.4", 375},
	row{"ipaddr.js", "1.9.1", 382},
	row{"math-intrinsics", "1.1.0", 389},
	row{"media-typer", "0.3.0", 396},
	row{"merge-descriptors", "1.0.3", 403},
	row{"methods", "1.1.2", 410},
	row{"mime", "1.6.0", 433},
	row{"mime-db", "1.52.0", 417},
	row{"mime-types", "2.1.35", 424},
	row{"ms", "2.0.0", 442},
	row{"ms", "2.1.3", 449},
	row{"negotiator", "0.6.3", 456},
	row{"object-inspect", "1.14.0", 463},
	row{"on-finished", "2.4.2", 470},
	row{"parseurl", "1.3.3", 479},
	row{"path-to-regexp", "0.1.13", 486},
	row{"proxy-addr", "2.0.8", 493},
	row{"qs", "6.16.2", 503},
	row{"range-parser", "1.2.1", 513},
	row{"raw-body", "2.5.3", 520},
	row{"safe-buffer", "5.2.1", 532},
	row{"safer-buffer", "2.1.2", 539},
	row{"send", "0.19.2", 556},
	row{"serve-static", "1.16.3", 577},
	row{"setprototypeof", "1.2.0", 589},
	row{"side-channel", "1.1.1", 631},
	row{"side-channel-list", "1.0.1", 596},
	row{"side-channel-map", "1.0.1", 606},
	row{"side-channel-weakmap", "1.0.2", 618},
	row{"statuses", "2.0.2", 644},
	row{"toidentifier", "1.0.1", 651},
	row{"type-is", "1.6.18", 658},
	row{"undici-types", "6.21.0", 668},
	row{"unpipe", "1.0.0", 675},
	row{"utils-merge", "1.0.1", 682},
	row{"vary", "1.1.2", 689},
)

type sampleTest struct {
	file string
	want lockfile.Result
}

func samples() []sampleTest {
	return []sampleTest{
		{"classic-express.lock", lockfile.Result{Format: classicFormatWords, Packages: classicExpress}},
		{"classic-alias.lock", lockfile.Result{Format: classicFormatWords, Packages: public(

			row{"lodash", "4.17.21", 10},
			row{"ms", "2.1.3", 5},
		)}},
		{"classic-git.lock", lockfile.Result{Format: classicFormatWords, NotRegistry: 2, Packages: public(

			row{"is-number", "6.0.0", 5},
		)}},
		{"classic-workspaces.lock", lockfile.Result{Format: classicFormatWords, Packages: public(

			row{"debug", "4.4.3", 5},
			row{"ms", "2.1.2", 12},
			row{"ms", "2.1.3", 17},
		)}},
		{"classic-local.lock", lockfile.Result{Format: classicFormatWords, NotRegistry: 2, Packages: public(

			row{"debug", "4.4.3", 5},
			row{"ms", "2.1.3", 19},
		)}},
		{"classic-node-ipc.lock", lockfile.Result{Format: classicFormatWords, Packages: public(
			row{"lodash", "4.17.21", 5},
			row{"node-ipc", "10.1.1", 10},
		)}},
		{"classic-private.lock", lockfile.Result{Format: classicFormatWords, Packages: lockfile.Finish([]lockfile.Package{
			{Ecosystem: lockfile.NPM, Name: "debug", Version: "4.4.3", From: lockfile.OtherRegistry, Registry: "artifactory.example.com", Line: 5},

			{Ecosystem: lockfile.NPM, Name: "ms", Version: "2.1.2", From: lockfile.OtherRegistry, Registry: "registry.example.org:4873", Line: 12},
			{Ecosystem: lockfile.NPM, Name: "ms", Version: "2.1.3", From: lockfile.Public, Line: 17},
		})}},
		{"berry-express.lock", lockfile.Result{Format: berryFormatWords(10), Packages: berryExpress}},
		{"berry-express-v9.lock", lockfile.Result{Format: berryFormatWords(9), Packages: berryExpress}},
		{"berry-express-v8.lock", lockfile.Result{Format: berryFormatWords(8), Packages: berryExpress}},
		{"berry-express-v7.lock", lockfile.Result{Format: berryFormatWords(7), Packages: berryExpress}},
		{"berry-express-v6.lock", lockfile.Result{Format: berryFormatWords(6), Packages: berryExpress}},
		{"berry-express-v5.lock", lockfile.Result{Format: berryFormatWords(5), Packages: berryExpress}},
		{"berry-express-v4.lock", lockfile.Result{Format: berryFormatWords(4), Packages: berryExpress}},
		{"berry-alias.lock", lockfile.Result{Format: berryFormatWords(10), Packages: public(

			row{"lodash", "4.17.21", 15},
			row{"ms", "2.1.3", 8},
		)}},
		{"berry-git.lock", lockfile.Result{Format: berryFormatWords(10), NotRegistry: 2, Packages: public(
			row{"is-number", "6.0.0", 15},
		)}},
		{"berry-workspaces.lock", lockfile.Result{Format: berryFormatWords(10), NotRegistry: 2, Packages: public(

			row{"debug", "4.4.3", 25},
			row{"ms", "2.1.2", 37},
			row{"ms", "2.1.3", 44},
		)}},
		{"berry-local.lock", lockfile.Result{Format: berryFormatWords(10), NotRegistry: 3, Packages: public(

			row{"debug", "4.4.3", 8},
			row{"ms", "2.1.3", 39},
		)}},
		{"berry-patch.lock", lockfile.Result{Format: berryFormatWords(10), NotRegistry: 2, Packages: public(

			row{"es-errors", "1.3.0", 8},
			row{"function-bind", "1.1.2", 15},
			row{"hasown", "2.0.4", 22},
			row{"is-core-module", "2.18.0", 31},
			row{"path-parse", "1.0.7", 40},
			row{"resolve", "1.22.14", 47},
			row{"supports-preserve-symlinks-flag", "1.0.0", 84},
			row{"typescript", "5.9.3", 91},
		)}},
		{"berry-node-ipc.lock", lockfile.Result{Format: berryFormatWords(10), Packages: public(
			row{"lodash", "4.17.21", 8},
			row{"node-ipc", "10.1.1", 15},
		)}},
	}
}

func TestSamples(t *testing.T) {
	for _, tt := range samples() {
		t.Run(tt.file, func(t *testing.T) {
			got, err := Read(sample(t, tt.file))
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			same(t, got, tt.want)
			again, err := Read(sample(t, tt.file))
			if err != nil || !slices.Equal(again.Packages, got.Packages) {
				t.Errorf("a second Read of the same bytes gave another result (%v)", err)
			}
		})
	}
}

func TestEverySampleChecked(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.lock"))
	if err != nil {
		t.Fatal(err)
	}
	checked := make(map[string]bool)
	for _, tt := range samples() {
		checked[tt.file] = true
	}
	for _, file := range files {
		if !checked[filepath.Base(file)] {
			t.Errorf("%s is not checked in samples", file)
		}
	}
	if len(files) != len(checked) {
		t.Errorf("%d files in testdata, and samples checks %d", len(files), len(checked))
	}
}
