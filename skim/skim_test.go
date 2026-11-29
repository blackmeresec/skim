package skim

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/check"
	"blackmere.dev/skim/find"
	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/lockfile/npmlock"
	"blackmere.dev/skim/setaside"
)

var today = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func testCopy(t *testing.T) *indexcopy.Copy {
	t.Helper()
	seed := sha256.Sum256([]byte("skim test key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	entries := []indexcopy.Entry{
		{Ecosystem: indexcopy.NPM, Name: "node-ipc", Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16"},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6"}}, Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}},
		{Ecosystem: indexcopy.PyPI, Name: "pymocks", All: true, Records: []string{"MAL-2022-7426"}},
	}
	var file bytes.Buffer
	if err := indexcopy.Write(&file, indexcopy.Head{Made: today, Seq: 7}, entries, private); err != nil {
		t.Fatal(err)
	}
	c, err := indexcopy.Open(file.Bytes(), []ed25519.PublicKey{private.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func text(t *testing.T, r Report) string {
	t.Helper()
	var out bytes.Buffer
	if err := Text(&out, r); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

var nodeIPC = check.Finding{
	Package: lockfile.Package{Ecosystem: lockfile.NPM, Name: "node-ipc", Version: "10.1.1", Line: 41},
	MoveTo:  "10.1.3", Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16",
}

func TestTextIsWhatTheDocumentationShows(t *testing.T) {
	finding := Report{Lockfiles: []Lockfile{{Path: "pnpm-lock.yaml", Named: 200, Checked: 200, Findings: []check.Finding{nodeIPC}}}}
	want := "" +
		"pnpm-lock.yaml            200 packages\n" +
		"Checking                  200/200\n" +
		"\n" +
		"✗ node-ipc@10.1.1         compromised\n" +
		"  move to                 10.1.3\n" +
		"\n" +
		"1 compromised. Exit code 1.\n"
	if got := text(t, finding); got != want {
		t.Errorf("a finding:\n%s\nwant:\n%s", got, want)
	}
	if finding.ExitCode() != ExitFinding {
		t.Errorf("exit %d", finding.ExitCode())
	}

	clean := Report{Lockfiles: []Lockfile{{Path: "pnpm-lock.yaml", Named: 200, Checked: 200}}}
	want = "" +
		"pnpm-lock.yaml            200 packages\n" +
		"Checking                  200/200\n" +
		"\n" +
		"✓ every package           clear\n" +
		"\n" +
		"0 compromised. Exit code 0.\n"
	if got := text(t, clean); got != want {
		t.Errorf("a clean run:\n%s\nwant:\n%s", got, want)
	}
	if clean.ExitCode() != ExitClear {
		t.Errorf("exit %d", clean.ExitCode())
	}
}

func TestTextForSeveralLockfiles(t *testing.T) {
	r := Report{Lockfiles: []Lockfile{
		{Path: "apps/web/pnpm-lock.yaml", Named: 310, Checked: 310},
		{Path: "apps/api/pnpm-lock.yaml", Named: 200, Checked: 200, Findings: []check.Finding{nodeIPC}},
		{Path: "packages/ui/pnpm-lock.yaml", Named: 12, Checked: 12},
	}}
	want := "" +
		"apps/web/pnpm-lock.yaml       ✓ clear\n" +
		"apps/api/pnpm-lock.yaml       ✗ 1 compromised\n" +
		"packages/ui/pnpm-lock.yaml    ✓ clear\n" +
		"\n" +
		"apps/api/pnpm-lock.yaml\n" +
		"✗ node-ipc@10.1.1         compromised\n" +
		"  move to                 10.1.3\n" +
		"\n" +
		"1 compromised. Exit code 1.\n"
	if got := text(t, r); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestTextSaysEverythingThatIsNotASimpleYesOrNo(t *testing.T) {
	entry := setaside.Entry{Ecosystem: lockfile.NPM, Name: "node-ipc", Version: "10.1.1", Note: "not in the built app", Until: "2027-01-01"}
	passed := setaside.Entry{Ecosystem: lockfile.PyPI, Name: "mistralai", Version: "2.4.6", Note: "waiting on a release", Until: "2026-11-01"}
	mistral := check.Finding{Package: lockfile.Package{Ecosystem: lockfile.PyPI, Name: "mistralai", Version: "2.4.6"}, Records: []string{"MAL-2026-3608"}}
	pymocks := check.Finding{Package: lockfile.Package{Ecosystem: lockfile.PyPI, Name: "pymocks", Version: "0.0.1", From: lockfile.OtherRegistry, Registry: "pypi.internal.example"}, Remove: true, MoveTo: "ignored"}
	long := check.Finding{Package: lockfile.Package{Ecosystem: lockfile.NPM, Name: "@a-scope/a-package-with-a-long-name", Version: "12.0.0-beta.1"}, MoveTo: "12.0.0"}

	cases := []struct {
		name string
		r    Report
		exit int
		want string
	}{
		{
			name: "no version on record, a package that is the attack itself, another registry, a date that has passed",
			r: Report{Lockfiles: []Lockfile{{
				Path: "requirements.txt", Named: 44, Checked: 41, Unpinned: 2, NotRegistry: 1,
				Findings: []check.Finding{mistral, pymocks},
				Expired:  map[string]setaside.Entry{"mistralai==2.4.6": passed},
			}}},
			exit: ExitFinding,
			want: "" +
				"requirements.txt          44 packages\n" +
				"Checking                  41/44\n" +
				"  not checked             2 with no exact version\n" +
				"  not checked             1 not from a registry\n" +
				"\n" +
				"✗ mistralai==2.4.6        compromised\n" +
				"  move to                 the record names no version\n" +
				"  set aside               until 2026-11-01, which has passed\n" +
				"\n" +
				"✗ pymocks==0.0.1          compromised\n" +
				"  remove it               every version of pymocks is the compromise\n" +
				"  from                    pypi.internal.example, not the public registry\n" +
				"\n" +
				"2 compromised. Exit code 1.\n",
		},
		{
			name: "a finding set aside does not stop the build, and is still shown",
			r:    Report{Lockfiles: []Lockfile{{Path: "package-lock.json", Named: 1, Checked: 1, Aside: []SetAside{{Finding: nodeIPC, Entry: entry}}}}},
			exit: ExitClear,
			want: "" +
				"package-lock.json         1 package\n" +
				"Checking                  1/1\n" +
				"\n" +
				"- node-ipc@10.1.1         set aside until 2027-01-01\n" +
				"  note                    not in the built app\n" +
				"\n" +
				"✓ every other package     clear\n" +
				"\n" +
				"0 compromised. 1 set aside. Exit code 0.\n",
		},
		{
			name: "a name too long for the column pushes the second one over, and no further",
			r:    Report{Lockfiles: []Lockfile{{Path: "a/very/long/path/to/a/lockfile/package-lock.json", Named: 3, Checked: 3, Findings: []check.Finding{long}}}},
			exit: ExitFinding,
			want: "" +
				"a/very/long/path/to/a/lockfile/package-lock.json  3 packages\n" +
				"Checking                  3/3\n" +
				"\n" +
				"✗ @a-scope/a-package-with-a-long-name@12.0.0-beta.1  compromised\n" +
				"  move to                 12.0.0\n" +
				"\n" +
				"1 compromised. Exit code 1.\n",
		},
		{
			name: "a lockfile that could not be read is not checked, and is never clear",
			r:    Report{Lockfiles: []Lockfile{{Path: "yarn.lock", Problem: "the lockfile is malformed"}}},
			exit: ExitNotChecked,
			want: "" +
				"yarn.lock                 not checked\n" +
				"  why                     the lockfile is malformed\n" +
				"\n" +
				"0 compromised. 1 not checked. Exit code 2.\n",
		},
		{
			name: "nothing to read at all",
			r:    Report{NotChecked: []string{"This folder has no lockfile in it that Skim reads"}},
			exit: ExitNotChecked,
			want: "" +
				"? This folder has no lockfile in it that Skim reads\n" +
				"\n" +
				"0 compromised. 1 not checked. Exit code 2.\n",
		},
		{
			name: "a version that cannot be told from the compromised ones is not passed as clear",
			r: Report{Lockfiles: []Lockfile{{
				Path: "package-lock.json", Named: 3, Checked: 2,
				Undecided: []lockfile.Package{{Ecosystem: lockfile.NPM, Name: "node-ipc", Version: "banana"}},
			}}},
			exit: ExitNotChecked,
			want: "" +
				"package-lock.json         3 packages\n" +
				"Checking                  2/3\n" +
				"\n" +
				"? node-ipc@banana         not checked\n" +
				"  why                     some versions of node-ipc are compromised, and this is not a version that can be told from them\n" +
				"\n" +
				"✓ every other package     clear\n" +
				"\n" +
				"0 compromised. 1 not checked. Exit code 2.\n",
		},
		{
			name: "several lockfiles, every state at once",
			r: Report{
				Lockfiles: []Lockfile{
					{Path: "a/package-lock.json", Named: 5, Checked: 5, Aside: []SetAside{{Finding: nodeIPC, Entry: entry}}},
					{Path: "b/requirements.txt", Named: 9, Checked: 7, Unpinned: 2},
					{Path: "c/yarn.lock", Problem: "the lockfile is malformed"},
					{Path: "d/requirements.txt", Named: 3, Checked: 3, Findings: []check.Finding{mistral}},
				},
				NotChecked: []string{"e/requirements.txt is a link, and Skim follows none: it was not read"},
			},
			exit: ExitFinding,
			want: "" +
				"a/package-lock.json    ✓ clear, 1 set aside\n" +
				"b/requirements.txt     ✓ clear (7 of 9 checked)\n" +
				"c/yarn.lock            ? not checked\n" +
				"d/requirements.txt     ✗ 1 compromised\n" +
				"\n" +
				"a/package-lock.json\n" +
				"- node-ipc@10.1.1         set aside until 2027-01-01\n" +
				"  note                    not in the built app\n" +
				"\n" +
				"b/requirements.txt\n" +
				"  not checked             2 with no exact version\n" +
				"\n" +
				"c/yarn.lock\n" +
				"  not checked             the lockfile is malformed\n" +
				"\n" +
				"d/requirements.txt\n" +
				"✗ mistralai==2.4.6        compromised\n" +
				"  move to                 the record names no version\n" +
				"\n" +
				"? e/requirements.txt is a link, and Skim follows none: it was not read\n" +
				"\n" +
				"1 compromised. 1 set aside. 2 not checked. Exit code 1.\n",
		},
	}
	for _, tc := range cases {
		if got := text(t, tc.r); got != tc.want {
			t.Errorf("%s:\n%s\nwant:\n%s", tc.name, got, tc.want)
		}
		if got := tc.r.ExitCode(); got != tc.exit {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.exit)
		}
	}
}

func TestHook(t *testing.T) {
	var out bytes.Buffer
	if err := Hook(&out, Report{Lockfiles: []Lockfile{{Path: "pnpm-lock.yaml", Named: 200, Checked: 200, Findings: []check.Finding{nodeIPC}}}}); err != nil {
		t.Fatal(err)
	}
	if want := "✗ node-ipc@10.1.1 is compromised\nNothing was committed.\n"; out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}

	out.Reset()
	if err := Hook(&out, Report{Lockfiles: []Lockfile{{Path: "pnpm-lock.yaml", Named: 200, Checked: 200}}}); err != nil || out.Len() != 0 {
		t.Errorf("a clean run printed %q (%v)", out.String(), err)
	}

	out.Reset()
	if err := Hook(&out, Report{Lockfiles: []Lockfile{{Path: "yarn.lock", Problem: "the lockfile is malformed"}}}); err != nil {
		t.Fatal(err)
	}
	if want := "? yarn.lock was not checked: the lockfile is malformed\nNothing was committed.\n"; out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}

func TestJSON(t *testing.T) {
	c := testCopy(t)
	entry := setaside.Entry{Ecosystem: lockfile.PyPI, Name: "mistralai", Version: "2.4.6", Note: "waiting on a release", Until: "2027-01-01"}
	mistral := check.Finding{Package: lockfile.Package{Ecosystem: lockfile.PyPI, Name: "mistralai", Version: "2.4.6"}, Records: []string{"MAL-2026-3608"}}
	pymocks := check.Finding{Package: lockfile.Package{Ecosystem: lockfile.PyPI, Name: "pymocks", Version: "0.0.1", From: lockfile.OtherRegistry, Registry: "pypi.internal.example"}, Remove: true, MoveTo: "must not be printed"}
	r := Report{
		Lockfiles: []Lockfile{
			{Path: "pnpm-lock.yaml", Format: "pnpm-lock.yaml, version 9.0", Named: 200, Checked: 200, Findings: []check.Finding{nodeIPC}},
			{Path: "requirements.txt", Named: 5, Checked: 3, Unpinned: 2, Findings: []check.Finding{pymocks}, Aside: []SetAside{{Finding: mistral, Entry: entry}}},
			{Path: "yarn.lock", Problem: "the lockfile is malformed"},
		},
		NotChecked: []string{"x is a link"},
	}
	var out bytes.Buffer
	if err := JSON(&out, r, c); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "\"name\": \"node-ipc\",\n      \"version\": \"10.1.1\",\n      \"move_to\": \"10.1.3\"") {
		t.Errorf("the documented fields are not there as documented:\n%s", out.String())
	}
	var got struct {
		Compromised []map[string]any `json:"compromised"`
		SetAside    []map[string]any `json:"set_aside"`
		Lockfiles   []map[string]any `json:"lockfiles"`
		NotChecked  []string         `json:"not_checked"`
		Index       map[string]any   `json:"index"`
		ExitCode    int              `json:"exit_code"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("it is not JSON: %v\n%s", err, out.String())
	}
	if len(got.Compromised) != 2 || len(got.SetAside) != 1 || len(got.Lockfiles) != 3 || got.ExitCode != ExitFinding {
		t.Fatalf("read back as %+v", got)
	}
	first := got.Compromised[0]
	if first["ecosystem"] != "npm" || first["lockfile"] != "pnpm-lock.yaml" || first["line"] != float64(41) || first["since"] != "2022-03-16" {
		t.Errorf("the first finding: %v", first)
	}

	second := got.Compromised[1]
	if _, has := second["move_to"]; has || second["remove"] != true || second["registry"] != "pypi.internal.example" {
		t.Errorf("the second finding: %v", second)
	}
	if aside := got.SetAside[0]; aside["name"] != "mistralai" || aside["note"] != "waiting on a release" || aside["until"] != "2027-01-01" {
		t.Errorf("set aside: %v", aside)
	}
	if want := []string{"yarn.lock: the lockfile is malformed", "x is a link"}; strings.Join(got.NotChecked, "|") != strings.Join(want, "|") {
		t.Errorf("not checked: %v", got.NotChecked)
	}
	if got.Index["seq"] != float64(7) || got.Index["names"] != float64(3) || got.Index["made"] != "2026-11-26T12:00:00Z" {
		t.Errorf("index: %v", got.Index)
	}

	out.Reset()
	if err := JSON(&out, Report{Lockfiles: []Lockfile{{Path: "yarn.lock", Named: 1, Checked: 1}}}, c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\"compromised\": [],") || !strings.Contains(out.String(), "\"exit_code\": 0") {
		t.Errorf("a clean run:\n%s", out.String())
	}

	out.Reset()
	if err := JSONFailure(&out, "there is no copy of the Index to check against"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "compromised") || !strings.Contains(out.String(), "\"exit_code\": 2") {
		t.Errorf("a failure:\n%s", out.String())
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("the pipe is closed") }

func TestAResultThatCouldNotBeWrittenIsAnError(t *testing.T) {
	r := Report{Lockfiles: []Lockfile{{Path: "yarn.lock", Named: 1, Checked: 1, Findings: []check.Finding{nodeIPC}}}}
	if err := Text(failing{}, r); err == nil {
		t.Error("Text wrote to a closed pipe and said nothing")
	}
	if err := Hook(failing{}, r); err == nil {
		t.Error("Hook wrote to a closed pipe and said nothing")
	}
	if err := JSON(failing{}, r, testCopy(t)); err == nil {
		t.Error("JSON wrote to a closed pipe and said nothing")
	}
}

const packageLock = `{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"express": "4.19.2", "node-ipc": "10.1.1"}},
    "node_modules/express": {"version": "4.19.2", "resolved": "https://registry.npmjs.org/express/-/express-4.19.2.tgz", "integrity": "sha512-aaaa"},
    "node_modules/node-ipc": {"version": "VERSION", "resolved": "https://registry.npmjs.org/node-ipc/-/node-ipc-VERSION.tgz", "integrity": "sha512-bbbb"}
  }
}
`

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestRunDoesNotPassAVersionItCannotPlace(t *testing.T) {
	lock := `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/express": {"version": "4.19.2"}, "node_modules/node-ipc": {"version": "banana"}}}`
	r := Run(Options{Paths: []string{project(t, map[string]string{"package-lock.json": lock})}, Copy: testCopy(t), Today: today})
	if len(r.Lockfiles) != 1 {
		t.Fatalf("%d lockfiles", len(r.Lockfiles))
	}
	l := r.Lockfiles[0]
	if len(l.Undecided) != 1 || l.Undecided[0].Name != "node-ipc" || l.Checked != 1 || l.Named != 2 || len(l.Findings) != 0 {
		t.Errorf("read as %+v", l)
	}
	if r.ExitCode() != ExitNotChecked {
		t.Errorf("exit %d, want %d: it was not checked, and that is never clear", r.ExitCode(), ExitNotChecked)
	}
}

func TestRunOnARealTree(t *testing.T) {
	c := testCopy(t)
	root := project(t, map[string]string{
		"apps/api/package-lock.json":             strings.ReplaceAll(packageLock, "VERSION", "10.1.1"),
		"apps/web/package-lock.json":             strings.ReplaceAll(packageLock, "VERSION", "10.1.3"),
		"services/ml/requirements.txt":           "mistralai==2.4.6\nrequests==2.32.3\nflask>=2\n",
		"services/old/requirements.txt":          "flask>=2\nrequests\n",
		"services/broken/package-lock.json":      "{\"lockfileVersion\": 3, \"packages\": {",
		"node_modules/x/package-lock.json":       strings.ReplaceAll(packageLock, "VERSION", "10.1.1"),
		"services/ml/.venv/lib/requirements.txt": "pymocks==0.0.1\n",
	})
	if err := os.Symlink(filepath.Join(root, "services", "ml", "requirements.txt"), filepath.Join(root, "requirements.txt")); err != nil {
		t.Fatal(err)
	}

	r := Run(Options{Paths: []string{root}, Copy: c, Today: today})
	byPath := map[string]Lockfile{}
	for _, l := range r.Lockfiles {
		rel, ok := strings.CutPrefix(l.Path, filepath.ToSlash(root)+"/")
		if !ok {
			t.Errorf("a path that is not under the folder asked for: %s", l.Path)
		}
		byPath[rel] = l
	}
	if len(byPath) != 5 {
		t.Fatalf("%d lockfiles, want 5 (what is installed is not the project's): %v", len(byPath), r.Lockfiles)
	}

	api := byPath["apps/api/package-lock.json"]
	if len(api.Findings) != 1 || api.Findings[0].Package.Name != "node-ipc" || api.Findings[0].MoveTo != "10.1.3" || api.Checked != 2 || api.Named != 2 || api.Problem != "" {
		t.Errorf("apps/api: %+v", api)
	}
	if web := byPath["apps/web/package-lock.json"]; len(web.Findings) != 0 || web.Checked != 2 || web.Problem != "" {
		t.Errorf("apps/web, which is on the version to move to: %+v", web)
	}
	ml := byPath["services/ml/requirements.txt"]
	if len(ml.Findings) != 1 || ml.Findings[0].Package.Name != "mistralai" || ml.Findings[0].MoveTo != "" || ml.Checked != 2 || ml.Unpinned != 1 || ml.Named != 3 {
		t.Errorf("services/ml: %+v", ml)
	}

	if old := byPath["services/old/requirements.txt"]; !strings.Contains(old.Problem, "nothing in it could be checked: 2 with no exact version") {
		t.Errorf("services/old: %+v", old)
	}
	if broken := byPath["services/broken/package-lock.json"]; broken.Problem == "" || len(broken.Findings) != 0 {
		t.Errorf("services/broken: %+v", broken)
	}

	if len(r.NotChecked) != 1 || !strings.HasSuffix(r.NotChecked[0], "/requirements.txt is a link, and Skim follows none: it was not read") {
		t.Errorf("not checked: %q", r.NotChecked)
	}
	if r.Compromised() != 2 || r.Unchecked() != 3 || r.ExitCode() != ExitFinding {
		t.Errorf("%d compromised, %d not checked, exit %d", r.Compromised(), r.Unchecked(), r.ExitCode())
	}

	apiFile := filepath.Join(root, "apps", "api", "package-lock.json")
	r = Run(Options{Paths: []string{apiFile, filepath.Join(root, "apps", "api"), apiFile}, Copy: c, Today: today})
	if len(r.Lockfiles) != 1 || r.Compromised() != 1 {
		t.Errorf("named three times: %d lockfiles, %d compromised", len(r.Lockfiles), r.Compromised())
	}
}

func TestRunEndsInOneOfThreeStates(t *testing.T) {
	c := testCopy(t)
	clean := strings.ReplaceAll(packageLock, "VERSION", "10.1.3")
	bad := strings.ReplaceAll(packageLock, "VERSION", "10.1.1")
	cases := []struct {
		name  string
		files map[string]string
		paths []string
		exit  int
	}{
		{"everything checked, nothing found", map[string]string{"package-lock.json": clean}, nil, ExitClear},
		{"a lockfile with no packages in it", map[string]string{"requirements.txt": "# nothing yet\n"}, nil, ExitClear},
		{"a finding", map[string]string{"package-lock.json": bad}, nil, ExitFinding},
		{"a finding beside a file that could not be read: the finding comes first", map[string]string{"package-lock.json": bad, "sub/package-lock.json": "{"}, nil, ExitFinding},
		{"a clean file beside one that could not be read", map[string]string{"package-lock.json": clean, "sub/package-lock.json": "{"}, nil, ExitNotChecked},
		{"no lockfile at all", map[string]string{"README.md": "hello"}, nil, ExitNotChecked},
		{"a lockfile that is only installed packages' own", map[string]string{"node_modules/a/package-lock.json": bad}, nil, ExitNotChecked},
		{"a path that is not there", map[string]string{"package-lock.json": clean}, []string{"absent"}, ExitNotChecked},
		{"a file that is not a lockfile", map[string]string{"package.json": "{}"}, []string{"package.json"}, ExitNotChecked},
		{"a clean folder and a path that is not there", map[string]string{"a/package-lock.json": clean}, []string{"a", "absent"}, ExitNotChecked},
		{"nothing pinned", map[string]string{"requirements.txt": "flask>=2\n"}, nil, ExitNotChecked},
	}
	for _, tc := range cases {
		root := project(t, tc.files)
		paths := []string{root}
		if tc.paths != nil {
			paths = nil
			for _, p := range tc.paths {
				paths = append(paths, filepath.Join(root, p))
			}
		}
		r := Run(Options{Paths: paths, Copy: c, Today: today})
		if got := r.ExitCode(); got != tc.exit {
			t.Errorf("%s: exit %d, want %d\n%s", tc.name, got, tc.exit, text(t, r))
		}
	}
}

func TestRunWithFindingsSetAside(t *testing.T) {
	c := testCopy(t)
	root := project(t, map[string]string{
		"package-lock.json": strings.ReplaceAll(packageLock, "VERSION", "10.1.1"),
		"requirements.txt":  "mistralai==2.4.6\n",
	})
	aside := func(file string) *setaside.List {
		t.Helper()
		list, err := setaside.Parse([]byte(file), today)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}

	list := aside("node-ipc@10.1.1\nnote not in the built app\nuntil 2027-01-01\n\nmistralai==2.4.6\nnote pinned by hash\nuntil 2026-11-26\n\nleft-pad@1.3.0\nnote long gone\nuntil 2026-12-01\n")
	r := Run(Options{Paths: []string{root}, Copy: c, Aside: list, Today: today})
	if r.Compromised() != 0 || r.SetAside() != 2 || r.ExitCode() != ExitClear {
		t.Errorf("both set aside: %d compromised, %d set aside, exit %d", r.Compromised(), r.SetAside(), r.ExitCode())
	}

	if len(r.Unused) != 1 || r.Unused[0].Name != "left-pad" {
		t.Errorf("unused: %+v", r.Unused)
	}

	r = Run(Options{Paths: []string{root}, Copy: c, Aside: list, Today: today.Add(24 * time.Hour)})
	if r.Compromised() != 1 || r.SetAside() != 1 || r.ExitCode() != ExitFinding {
		t.Errorf("a day later: %d compromised, %d set aside, exit %d", r.Compromised(), r.SetAside(), r.ExitCode())
	}
	if out := text(t, r); !strings.Contains(out, "  set aside               until 2026-11-26, which has passed\n") {
		t.Errorf("a day later, the date that passed is not shown:\n%s", out)
	}

	r = Run(Options{Paths: []string{root}, Copy: c, Aside: aside("node-ipc@10.1.2\nnote the other one\nuntil 2027-01-01\n"), Today: today})
	if r.Compromised() != 2 || r.SetAside() != 0 {
		t.Errorf("another version set aside: %d compromised, %d set aside", r.Compromised(), r.SetAside())
	}
}

func TestCheckBytesIsTheStepRunMakes(t *testing.T) {
	c := testCopy(t)
	data := []byte(strings.ReplaceAll(packageLock, "VERSION", "10.1.1"))
	l, packages := CheckBytes("package-lock.json", find.NPMLock, data, check.Against{Copy: c, Today: today})

	r := Run(Options{Paths: []string{filepath.Join(project(t, map[string]string{"package-lock.json": string(data)}), "package-lock.json")}, Copy: c, Today: today})
	if len(r.Lockfiles) != 1 {
		t.Fatalf("%d lockfiles", len(r.Lockfiles))
	}
	ran := r.Lockfiles[0]
	ran.Path = l.Path
	if !reflect.DeepEqual(l, ran) {
		t.Errorf("from the bytes:\n%+v\nfrom the file:\n%+v", l, ran)
	}

	read, err := npmlock.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(packages, read.Packages) || len(packages) != 2 {
		t.Errorf("the packages compared: %+v, the reader's: %+v", packages, read.Packages)
	}
}

func TestCheckBytesReadsNothingItShouldNot(t *testing.T) {
	c := check.Against{Copy: testCopy(t)}
	finding := []byte("mistralai==2.4.6\n")

	l, packages := CheckBytes("notes.md", "", finding, c)
	if l.Problem != find.NotALockfile("notes.md").Error() || packages != nil || len(l.Findings) != 0 {
		t.Errorf("a file of no format: %+v, %v", l, packages)
	}
	if exit := (Report{Lockfiles: []Lockfile{l}}).ExitCode(); exit != ExitNotChecked {
		t.Errorf("a file of no format: exit %d", exit)
	}

	big := append(append([]byte{}, finding...), bytes.Repeat([]byte("#"), lockfile.MaxFile)...)
	l, packages = CheckBytes("requirements.txt", find.Requirements, big, c)
	if l.Problem != "it could not be read: "+lockfile.ErrTooLarge.Error() || packages != nil || len(l.Findings) != 0 || l.Format != "" {
		t.Errorf("a file over the limit: %+v, %v", l, packages)
	}

	l, packages = CheckBytes("package-lock.json", find.NPMLock, []byte("{"), c)
	if l.Problem == "" || packages != nil {
		t.Errorf("broken bytes: %+v, %v", l, packages)
	}
	l, packages = CheckBytes("requirements.txt", find.Requirements, []byte("flask>=2\nrequests\n"), c)
	if l.Problem != "nothing in it could be checked: 2 with no exact version" || packages != nil {
		t.Errorf("nothing pinned: %+v, %v", l, packages)
	}
}
