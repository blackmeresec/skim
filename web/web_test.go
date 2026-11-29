package web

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
	"blackmere.dev/skim/skim"
)

func testKey(word string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("web test key: " + word))
	return ed25519.NewKeyFromSeed(seed[:])
}

func public(key ed25519.PrivateKey) []ed25519.PublicKey {
	return []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}
}

var testHead = indexcopy.Head{Made: time.Date(2026, 11, 26, 22, 52, 31, 0, time.UTC), Seq: 1764197551}

func testEntries() []indexcopy.Entry {
	return []indexcopy.Entry{
		{Ecosystem: indexcopy.NPM, Name: "node-ipc", Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16", Note: "Embedded malicious code."},
		{Ecosystem: indexcopy.NPM, Name: "ua-parser-js", Versions: []indexcopy.Flagged{{Version: "0.7.29", MoveTo: "0.7.30"}, {Version: "0.8.0", MoveTo: "0.8.1"}, {Version: "1.0.0", MoveTo: "1.0.1"}}, Records: []string{"GHSA-pjwm-rvh2-c87w"}, Since: "2021-10-22"},
		{Ecosystem: indexcopy.NPM, Name: "colors", Versions: []indexcopy.Flagged{{Version: "1.4.44-liberty-2"}}, Ranges: []indexcopy.Range{{From: "1.4.1", To: "1.4.2", Through: true}}, Records: []string{"GHSA-5rqg-jm4f-cqx7"}, Since: "2022-01-10"},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6"}}, Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}, Since: "2026-05-12"},
		{Ecosystem: indexcopy.PyPI, Name: "ctx", Ranges: []indexcopy.Range{{To: "0.1.4", Through: true}, {From: "0.1.2.post1"}}, Records: []string{"GHSA-4g82-3jcr-q52w", "GHSA-67r3-h899-9w95"}, Since: "2022-05-25"},
		{Ecosystem: indexcopy.PyPI, Name: "pymocks", All: true, Records: []string{"MAL-2022-7426"}, Since: "2022-06-21"},
		{Ecosystem: indexcopy.PyPI, Name: "flask-login", Versions: []indexcopy.Flagged{{Version: "1"}}, Records: []string{"TEST-0001"}},
	}
}

func copyOf(t testing.TB, head indexcopy.Head, entries []indexcopy.Entry, key ed25519.PrivateKey) []byte {
	t.Helper()
	var file bytes.Buffer
	if err := indexcopy.Write(&file, head, entries, key); err != nil {
		t.Fatal(err)
	}
	return file.Bytes()
}

func testEngine(t testing.TB) (*Engine, *indexcopy.Copy) {
	t.Helper()
	key := testKey("index")
	data := copyOf(t, testHead, testEntries(), key)
	e, err := Open(data, public(key))
	if err != nil {
		t.Fatal(err)
	}
	c, err := indexcopy.Open(data, public(key))
	if err != nil {
		t.Fatal(err)
	}
	return e, c
}

func sample(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOpen(t *testing.T) {
	e, _ := testEngine(t)
	want := Index{Made: "2026-11-26T22:52:31Z", Seq: 1764197551, Names: 7, NPM: 3, PyPI: 4}
	if got := e.Index(); got != want {
		t.Errorf("Index() = %+v, want %+v", got, want)
	}
}

func TestOpenRefusesACopyNotSignedByATrustedKey(t *testing.T) {
	key := testKey("index")
	good := copyOf(t, testHead, testEntries(), key)

	if _, err := Open(copyOf(t, testHead, testEntries(), testKey("someone else")), public(key)); !errors.Is(err, indexcopy.ErrSignature) {
		t.Errorf("a copy signed by another key: %v, want %v", err, indexcopy.ErrSignature)
	}
	if _, err := Open(good, nil); !errors.Is(err, indexcopy.ErrSignature) {
		t.Errorf("a copy with no key trusted: %v", err)
	}

	for _, at := range []int{0, 5, 13, 40, 77, 80, len(good) / 2, len(good) - 1} {
		changed := append([]byte{}, good...)
		changed[at] ^= 0x01
		if _, err := Open(changed, public(key)); !errors.Is(err, indexcopy.ErrSignature) {
			t.Errorf("byte %d changed: %v, want %v", at, err, indexcopy.ErrSignature)
		}
	}
	if _, err := Open(good[:len(good)-1], public(key)); !errors.Is(err, indexcopy.ErrSignature) {
		t.Errorf("cut short by a byte: %v", err)
	}
}

const banana = `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/express": {"version": "4.19.2"}, "node_modules/node-ipc": {"version": "banana"}}}`

type lockSample struct {
	what string
	name string
	data []byte

	exit        int
	compromised int
	undecided   int
	notChecked  string
	file        string
}

func lockSamples(t testing.TB) []lockSample {
	notALockfile := func(shown string) string { return find.NotALockfile(shown).Error() }
	clean := sample(t, "lockfile/npmlock/testdata/v3-express.json")
	return []lockSample{
		{what: "package-lock.json with a finding", name: "package-lock.json", data: sample(t, "lockfile/npmlock/testdata/v3-node-ipc.json"), exit: 1, compromised: 1},
		{what: "pnpm-lock.yaml with a finding", name: "pnpm-lock.yaml", data: sample(t, "lockfile/pnpmlock/testdata/v9-node-ipc.yaml"), exit: 1, compromised: 1},
		{what: "yarn.lock (classic) with a finding", name: "yarn.lock", data: sample(t, "lockfile/yarnlock/testdata/classic-node-ipc.lock"), exit: 1, compromised: 1},
		{what: "yarn.lock (berry) with a finding", name: "yarn.lock", data: sample(t, "lockfile/yarnlock/testdata/berry-node-ipc.lock"), exit: 1, compromised: 1},
		{what: "requirements.txt with findings", name: "requirements.txt", data: sample(t, "lockfile/requirements/testdata/hand-compromised.txt"), exit: 1, compromised: 2},
		{what: "a clean file", name: "package-lock.json", data: clean, exit: 0},
		{what: "a clean file from another registry", name: "package-lock.json", data: sample(t, "lockfile/npmlock/testdata/v2-private-registry.json"), exit: 0},
		{what: "a version that cannot be told from flagged ones", name: "package-lock.json", data: []byte(banana), exit: 2, undecided: 1},
		{what: "a finding from another registry", name: "requirements.txt", data: []byte("--index-url https://pypi.internal.example/simple\nmistralai==2.4.6\nrequests==2.32.3\n"), exit: 1, compromised: 1},
		{what: "a package that is the attack itself", name: "requirements.txt", data: []byte("pymocks==0.0.1\nrequests==2.32.3\n"), exit: 1, compromised: 1},
		{what: "a requirements file under another name", name: "deps.txt", data: []byte("mistralai==2.4.6\nrequests==2.32.3\n"), exit: 1, compromised: 1},
		{what: "a requirements file under another name, clean", name: "dev-requirements.txt", data: []byte("requests==2.32.3\nflask>=2\n"), exit: 0},
		{what: "a name that is no lockfile", name: "notes.md", data: []byte("mistralai==2.4.6\n"), exit: 2, notChecked: notALockfile("notes.md")},
		{what: "a name that is no lockfile, and no bytes", name: "package.json", data: nil, exit: 2, notChecked: notALockfile("package.json")},
		{what: "empty bytes as a package-lock.json", name: "package-lock.json", data: []byte{}, exit: 2},
		{what: "empty bytes as a yarn.lock", name: "yarn.lock", data: []byte{}, exit: 2},
		{what: "empty bytes as a requirements.txt: no package in it", name: "requirements.txt", data: []byte{}, exit: 0},
		{what: "broken bytes", name: "package-lock.json", data: []byte(`{"lockfileVersion": 3, "packages": {`), exit: 2},
		{what: "binary bytes", name: "pnpm-lock.yaml", data: []byte{0x00, 0xff, 0x1b, '[', '2', 'J', 0x7f}, exit: 2},
		{what: "a file that names packages and pins none", name: "requirements.txt", data: []byte("flask>=2\nrequests\n"), exit: 2, notChecked: "nothing in it could be checked: 2 with no exact version"},
		{what: "a name given as a path, of no lockfile", name: "../../etc/passwd", data: []byte("root:x:0:0:root:/root:/bin/sh\n"), exit: 2, notChecked: notALockfile("passwd"), file: "passwd"},
		{what: "a name given as a Windows path", name: `C:\x\package-lock.json`, data: clean, exit: 0, file: "package-lock.json"},
		{what: "a name with escape sequences, of no lockfile", name: "\x1b[31mpackage-lock.json", data: clean, exit: 2, notChecked: notALockfile("?[31mpackage-lock.json"), file: "?[31mpackage-lock.json"},
		{what: "a name with escape sequences, read as requirements", name: "requirements-\x1b[2J\u202e.txt", data: []byte("mistralai==2.4.6\n"), exit: 1, compromised: 1, file: "requirements-?[2J?.txt"},
	}
}

func overLimit() lockSample {
	data := append([]byte("mistralai==2.4.6\n"), bytes.Repeat([]byte("#"), lockfile.MaxFile)...)
	return lockSample{what: "a file over the limit", name: "requirements.txt", data: data, exit: 2, notChecked: "it could not be read: " + lockfile.ErrTooLarge.Error()}
}

func TestLockfile(t *testing.T) {
	e, _ := testEngine(t)
	for _, s := range append(lockSamples(t), overLimit()) {
		f := e.Lockfile(s.name, s.data)
		file := s.file
		if file == "" {
			file = s.name
		}
		if f.File != file || f.ExitCode != s.exit || f.Compromised != s.compromised || f.Undecided != s.undecided {
			t.Errorf("%s: file %q, exit %d, %d compromised, %d undecided; want %q, %d, %d, %d", s.what, f.File, f.ExitCode, f.Compromised, f.Undecided, file, s.exit, s.compromised, s.undecided)
		}
		if s.notChecked != "" && f.NotChecked != s.notChecked {
			t.Errorf("%s: not checked %q, want %q", s.what, f.NotChecked, s.notChecked)
		}
		if s.exit == 2 && f.NotChecked == "" && f.Undecided == 0 {
			t.Errorf("%s: exit 2 and nothing says why", s.what)
		}
		if f.Rows == nil {
			t.Errorf("%s: rows is nil, and is to be a list", s.what)
		}
		if f.NotChecked != "" && (len(f.Rows) != 0 || f.Checked != 0) {
			t.Errorf("%s: not checked, and %d rows, %d checked", s.what, len(f.Rows), f.Checked)
		}
		if find.Printable(f.File) != f.File {
			t.Errorf("%s: %q is not safe to print", s.what, f.File)
		}
		states := map[string]int{}
		for _, row := range f.Rows {
			states[row.State]++
		}
		if states[StateCompromised] != f.Compromised || states[StateUndecided] != f.Undecided || states[StateClear] != f.Checked-f.Compromised {
			t.Errorf("%s: rows %v for %d checked, %d compromised, %d undecided", s.what, states, f.Checked, f.Compromised, f.Undecided)
		}
		if f.NotChecked == "" && f.Packages != len(f.Rows)+f.NoExactVersion+f.NotFromARegistry {
			t.Errorf("%s: %d packages and %d rows", s.what, f.Packages, len(f.Rows))
		}
	}
}

type commandJSON struct {
	Compromised []struct {
		Name      string   `json:"name"`
		Version   string   `json:"version"`
		MoveTo    string   `json:"move_to"`
		Remove    bool     `json:"remove"`
		Ecosystem string   `json:"ecosystem"`
		Line      int      `json:"line"`
		Registry  string   `json:"registry"`
		Records   []string `json:"records"`
		Since     string   `json:"since"`
	} `json:"compromised"`
	Lockfiles []struct {
		Path           string `json:"path"`
		Format         string `json:"format"`
		Packages       int    `json:"packages"`
		Checked        int    `json:"checked"`
		NoExactVersion int    `json:"no_exact_version"`
		NotARegistry   int    `json:"not_from_a_registry"`
		Compromised    int    `json:"compromised"`
		NotChecked     string `json:"not_checked"`
	} `json:"lockfiles"`
	NotChecked []string `json:"not_checked"`
	ExitCode   int      `json:"exit_code"`
}

func TestLockfileIsWhatTheCommandSays(t *testing.T) {
	e, c := testEngine(t)
	for _, s := range append(lockSamples(t), overLimit()) {
		t.Run(s.what, func(t *testing.T) { sameAsTheCommand(t, e, c, s) })
	}
}

func sameAsTheCommand(t *testing.T, e *Engine, c *indexcopy.Copy, s lockSample) {
	t.Helper()

	name := s.name[strings.LastIndexAny(s.name, `/\`)+1:]
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), s.data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	report := skim.Run(skim.Options{Paths: []string{name}, Copy: c, Today: testHead.Made})
	var out bytes.Buffer
	if err := skim.JSON(&out, report, c); err != nil {
		t.Fatal(err)
	}
	var cmd commandJSON
	if err := json.Unmarshal(out.Bytes(), &cmd); err != nil {
		t.Fatal(err)
	}

	f := e.Lockfile(s.name, s.data)
	if f.ExitCode != cmd.ExitCode || f.ExitCode != report.ExitCode() {
		t.Errorf("exit %d, the command's %d", f.ExitCode, cmd.ExitCode)
	}
	if len(cmd.Lockfiles) == 0 {
		if len(cmd.NotChecked) != 1 || f.NotChecked != cmd.NotChecked[0] || f.Packages != 0 || len(f.Rows) != 0 || f.Format != "" {
			t.Errorf("not a lockfile: %q (%d packages, %d rows), the command's %q", f.NotChecked, f.Packages, len(f.Rows), cmd.NotChecked)
		}
		return
	}
	if len(cmd.Lockfiles) != 1 || len(report.Lockfiles) != 1 {
		t.Fatalf("the command read %d lockfiles", len(cmd.Lockfiles))
	}
	l := cmd.Lockfiles[0]
	if f.File != l.Path || f.Format != l.Format || f.Packages != l.Packages || f.Checked != l.Checked ||
		f.NoExactVersion != l.NoExactVersion || f.NotFromARegistry != l.NotARegistry || f.Compromised != l.Compromised || f.NotChecked != l.NotChecked {
		t.Errorf("the page:\n%+v\nthe command:\n%+v", f, l)
	}

	var found, undecided []Row
	for _, row := range f.Rows {
		switch row.State {
		case StateCompromised:
			found = append(found, row)
		case StateUndecided:
			undecided = append(undecided, row)
		}
	}
	if len(found) != len(cmd.Compromised) {
		t.Fatalf("%d findings, the command's %d", len(found), len(cmd.Compromised))
	}
	for i, want := range cmd.Compromised {
		got := found[i]
		if got.Name != want.Name || got.Version != want.Version || got.MoveTo != want.MoveTo || got.Remove != want.Remove ||
			got.Ecosystem != want.Ecosystem || got.Line != want.Line || got.Registry != want.Registry ||
			!reflect.DeepEqual(got.Records, want.Records) || got.Since != want.Since {
			t.Errorf("finding %d:\n%+v\nthe command's:\n%+v", i, got, want)
		}
		if note := report.Lockfiles[0].Findings[i].Note; got.Note != note {
			t.Errorf("finding %d: note %q, the command's %q", i, got.Note, note)
		}
	}
	ran := report.Lockfiles[0].Undecided
	if len(undecided) != len(ran) {
		t.Fatalf("%d undecided, the command's %d", len(undecided), len(ran))
	}
	for i, p := range ran {
		if row := undecided[i]; row.Ecosystem != p.Ecosystem || row.Name != p.Name || row.Version != p.Version {
			t.Errorf("undecided %d: %+v, the command's %+v", i, row, p)
		}
	}
}

func TestLockfileRows(t *testing.T) {
	e, _ := testEngine(t)
	f := e.Lockfile("package-lock.json", sample(t, "lockfile/npmlock/testdata/v3-node-ipc.json"))
	var nodeIPC *Row
	for i, row := range f.Rows {
		if row.Name == "node-ipc" {
			nodeIPC = &f.Rows[i]
			continue
		}
		if row.State != StateClear || row.Ecosystem != lockfile.NPM || row.MoveTo != "" || row.Records != nil || row.Registry != "" {
			t.Errorf("a clean row: %+v", row)
		}
	}
	if nodeIPC == nil {
		t.Fatal("no row for node-ipc")
	}
	want := Row{Ecosystem: "npm", Name: "node-ipc", Version: "10.1.1", Line: nodeIPC.Line, State: StateCompromised, MoveTo: "10.1.3", Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16", Note: "Embedded malicious code."}
	if !reflect.DeepEqual(*nodeIPC, want) || nodeIPC.Line == 0 {
		t.Errorf("node-ipc: %+v", *nodeIPC)
	}

	f = e.Lockfile("requirements.txt", []byte("--index-url https://pypi.internal.example/simple\nmistralai==2.4.6\nrequests==2.32.3\n"))
	for _, row := range f.Rows {
		if row.Registry != "pypi.internal.example" {
			t.Errorf("a row from another registry: %+v", row)
		}
	}

	f = e.Lockfile("requirements.txt", []byte("pymocks==0.0.1\n"))
	if len(f.Rows) != 1 || !f.Rows[0].Remove || f.Rows[0].MoveTo != "" || f.Rows[0].State != StateCompromised {
		t.Errorf("pymocks: %+v", f.Rows)
	}

	f = e.Lockfile("package-lock.json", []byte(banana))
	if len(f.Rows) != 2 || f.Rows[1].Name != "node-ipc" || f.Rows[1].State != StateUndecided || f.Rows[1].Records != nil || f.ExitCode != skim.ExitNotChecked {
		t.Errorf("banana: %+v", f)
	}
}

func TestARowThatSaysRemoveItHasNoVersionToMoveTo(t *testing.T) {
	p := lockfile.Package{Ecosystem: lockfile.PyPI, Name: "pymocks", Version: "0.0.1", Line: 1}
	l := skim.Lockfile{Findings: []check.Finding{{Package: p, Remove: true, MoveTo: "must not be shown", Records: []string{"MAL-2022-7426"}}}}
	got := rows(l, []lockfile.Package{p})
	if len(got) != 1 || got[0].MoveTo != "" || !got[0].Remove || got[0].State != StateCompromised {
		t.Errorf("rows: %+v", got)
	}
}

func TestLockfileNeverOpensTheName(t *testing.T) {
	e, _ := testEngine(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(path, sample(t, "lockfile/npmlock/testdata/v3-node-ipc.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := e.Lockfile(path, sample(t, "lockfile/npmlock/testdata/v3-express.json"))
	if f.File != "package-lock.json" || f.ExitCode != skim.ExitClear || f.Compromised != 0 {
		t.Errorf("the name was taken for a path: %+v", f)
	}

	f = e.Lockfile(filepath.Join(dir, "absent", "requirements.txt"), []byte("mistralai==2.4.6\n"))
	if f.File != "requirements.txt" || f.ExitCode != skim.ExitFinding {
		t.Errorf("a name in a folder that is not there: %+v", f)
	}
}

func TestLockfileJSON(t *testing.T) {
	e, _ := testEngine(t)
	cases := []struct {
		name, data, want string
	}{
		{
			name: "requirements.txt",
			data: "mistralai==2.4.6\npymocks==0.0.1\nrequests==2.32.3\nctx==0.2.2\nflask>=2\n",
			want: `{"file":"requirements.txt","format":"requirements.txt","packages":5,"checked":4,"no_exact_version":1,"not_from_a_registry":0,"compromised":3,"undecided":0,"exit_code":1,"rows":[` +
				`{"ecosystem":"pypi","name":"ctx","version":"0.2.2","line":4,"state":"compromised","records":["GHSA-4g82-3jcr-q52w","GHSA-67r3-h899-9w95"],"since":"2022-05-25"},` +
				`{"ecosystem":"pypi","name":"mistralai","version":"2.4.6","line":1,"state":"compromised","records":["GHSA-wx9m-wx4f-4cmg","MAL-2026-3608"],"since":"2026-05-12"},` +
				`{"ecosystem":"pypi","name":"pymocks","version":"0.0.1","line":2,"state":"compromised","remove":true,"records":["MAL-2022-7426"],"since":"2022-06-21"},` +
				`{"ecosystem":"pypi","name":"requests","version":"2.32.3","line":3,"state":"clear"}]}`,
		},
		{
			name: "package-lock.json",
			data: "{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\"name\": \"app\"},\n" +
				"    \"node_modules/express\": {\"version\": \"4.19.2\", \"resolved\": \"https://npm.internal.example/express/-/express-4.19.2.tgz\"},\n" +
				"    \"node_modules/node-ipc\": {\"version\": \"banana\", \"resolved\": \"https://npm.internal.example/node-ipc/-/node-ipc-banana.tgz\"}\n  }\n}\n",
			want: `{"file":"package-lock.json","format":"package-lock.json, version 3","packages":2,"checked":1,"no_exact_version":0,"not_from_a_registry":0,"compromised":0,"undecided":1,"exit_code":2,"rows":[` +
				`{"ecosystem":"npm","name":"express","version":"4.19.2","registry":"npm.internal.example","line":5,"state":"clear"},` +
				`{"ecosystem":"npm","name":"node-ipc","version":"banana","registry":"npm.internal.example","line":6,"state":"undecided"}]}`,
		},
		{
			name: "notes.md",
			data: "mistralai==2.4.6\n",
			want: `{"file":"notes.md","packages":0,"checked":0,"no_exact_version":0,"not_from_a_registry":0,"compromised":0,"undecided":0,` +
				`"not_checked":"notes.md is not a lockfile Skim reads (package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt)","exit_code":2,"rows":[]}`,
		},
	}
	for _, tc := range cases {
		got, err := json.Marshal(e.Lockfile(tc.name, []byte(tc.data)))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("%q:\n%s\nwant:\n%s", tc.data, got, tc.want)
		}
	}
}

func TestPackage(t *testing.T) {
	e, _ := testEngine(t)
	nodeIPC := &Flagged{Stretches: []Stretch{{From: "10.1.1", To: "10.1.3"}}}
	colors := &Flagged{Versions: []FlaggedVersion{{Version: "1.4.44-liberty-2"}}, Stretches: []Stretch{{From: "1.4.1", To: "1.4.2", Through: true}}}
	ctx := &Flagged{Stretches: []Stretch{{To: "0.1.4", Through: true}, {From: "0.1.2.post1"}}}
	uaParser := &Flagged{Versions: []FlaggedVersion{{Version: "0.7.29", MoveTo: "0.7.30"}, {Version: "0.8.0", MoveTo: "0.8.1"}, {Version: "1.0.0", MoveTo: "1.0.1"}}}
	ipcRecords, ipcSince, ipcNote := []string{"GHSA-97m3-w2cp-4xx6"}, "2022-03-16", "Embedded malicious code."

	cases := []struct {
		ecosystem, name, version string
		want                     []Answer
	}{
		{"npm", "node-ipc", "10.1.1", []Answer{{Ecosystem: "npm", State: StateCompromised, MoveTo: "10.1.3", Records: ipcRecords, Since: ipcSince, Note: ipcNote, Flagged: nodeIPC}}},
		{"npm", "node-ipc", "10.1.3", []Answer{{Ecosystem: "npm", State: StateClear, Records: ipcRecords, Since: ipcSince, Note: ipcNote, Flagged: nodeIPC}}},
		{"npm", "node-ipc", "banana", []Answer{{Ecosystem: "npm", State: StateUndecided, Records: ipcRecords, Since: ipcSince, Note: ipcNote, Flagged: nodeIPC}}},
		{"npm", "node-ipc", "", []Answer{{Ecosystem: "npm", State: StateListed, Records: ipcRecords, Since: ipcSince, Note: ipcNote, Flagged: nodeIPC}}},
		{"npm", "left-pad", "1.3.0", []Answer{{Ecosystem: "npm", State: StateUnknown}}},
		{"npm", "left-pad", "", []Answer{{Ecosystem: "npm", State: StateUnknown}}},

		{"npm", "Node-IPC", "10.1.1", []Answer{{Ecosystem: "npm", State: StateUnknown}}},

		{"npm", "ua-parser-js", "0.7.29", []Answer{{Ecosystem: "npm", State: StateCompromised, MoveTo: "0.7.30", Records: []string{"GHSA-pjwm-rvh2-c87w"}, Since: "2021-10-22", Flagged: uaParser}}},
		{"npm", "ua-parser-js", "0.7.30", []Answer{{Ecosystem: "npm", State: StateClear, Records: []string{"GHSA-pjwm-rvh2-c87w"}, Since: "2021-10-22", Flagged: uaParser}}},

		{"npm", "ua-parser-js", "banana", []Answer{{Ecosystem: "npm", State: StateClear, Records: []string{"GHSA-pjwm-rvh2-c87w"}, Since: "2021-10-22", Flagged: uaParser}}},

		{"npm", "colors", "1.4.2", []Answer{{Ecosystem: "npm", State: StateCompromised, Records: []string{"GHSA-5rqg-jm4f-cqx7"}, Since: "2022-01-10", Flagged: colors}}},
		{"npm", "colors", "1.4.3", []Answer{{Ecosystem: "npm", State: StateClear, Records: []string{"GHSA-5rqg-jm4f-cqx7"}, Since: "2022-01-10", Flagged: colors}}},
		{"npm", "colors", "1.4.44-liberty-2", []Answer{{Ecosystem: "npm", State: StateCompromised, Records: []string{"GHSA-5rqg-jm4f-cqx7"}, Since: "2022-01-10", Flagged: colors}}},

		{"pypi", "pymocks", "0.0.1", []Answer{{Ecosystem: "pypi", State: StateCompromised, Remove: true, Records: []string{"MAL-2022-7426"}, Since: "2022-06-21", Flagged: &Flagged{All: true}}}},

		{"pypi", "ctx", "0.1.0", []Answer{{Ecosystem: "pypi", State: StateCompromised, Records: []string{"GHSA-4g82-3jcr-q52w", "GHSA-67r3-h899-9w95"}, Since: "2022-05-25", Flagged: ctx}}},
		{"pypi", "ctx", "0.2.2", []Answer{{Ecosystem: "pypi", State: StateCompromised, Records: []string{"GHSA-4g82-3jcr-q52w", "GHSA-67r3-h899-9w95"}, Since: "2022-05-25", Flagged: ctx}}},
		{"pypi", "ctx", "banana", []Answer{{Ecosystem: "pypi", State: StateUndecided, Records: []string{"GHSA-4g82-3jcr-q52w", "GHSA-67r3-h899-9w95"}, Since: "2022-05-25", Flagged: ctx}}},

		{"pypi", "Flask_Login", "1", []Answer{{Ecosystem: "pypi", State: StateCompromised, Records: []string{"TEST-0001"}, Flagged: &Flagged{Versions: []FlaggedVersion{{Version: "1"}}}}}},
		{"pypi", "flask-login", "1.0", []Answer{{Ecosystem: "pypi", State: StateCompromised, Records: []string{"TEST-0001"}, Flagged: &Flagged{Versions: []FlaggedVersion{{Version: "1"}}}}}},
		{"pypi", "FLASK.login", "1.0.1", []Answer{{Ecosystem: "pypi", State: StateClear, Records: []string{"TEST-0001"}, Flagged: &Flagged{Versions: []FlaggedVersion{{Version: "1"}}}}}},

		{"", "node-ipc", "10.1.1", []Answer{{Ecosystem: "npm", State: StateCompromised, MoveTo: "10.1.3", Records: ipcRecords, Since: ipcSince, Note: ipcNote, Flagged: nodeIPC}, {Ecosystem: "pypi", State: StateUnknown}}},
		{"", "mistralai", "2.4.6", []Answer{{Ecosystem: "npm", State: StateUnknown}, {Ecosystem: "pypi", State: StateCompromised, Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}, Since: "2026-05-12", Flagged: &Flagged{Versions: []FlaggedVersion{{Version: "2.4.6"}}}}}},
		{"", "left-pad", "", []Answer{{Ecosystem: "npm", State: StateUnknown}, {Ecosystem: "pypi", State: StateUnknown}}},

		{"npm", strings.Repeat("a", 214), strings.Repeat("1", 128), []Answer{{Ecosystem: "npm", State: StateUnknown}}},
	}
	for _, tc := range cases {
		got, err := e.Package(tc.ecosystem, tc.name, tc.version)
		if err != nil {
			t.Errorf("%s %s %s: %v", tc.ecosystem, tc.name, tc.version, err)
			continue
		}
		for i := range got.Answers {
			a := &got.Answers[i]
			if (a.State == StateUnknown) != (len(a.History) == 0) {
				t.Errorf("%s %s %s: %s, with %d incidents of history", tc.ecosystem, tc.name, tc.version, a.State, len(a.History))
			}

			a.History = nil
		}
		want := Package{Name: tc.name, Version: tc.version, Answers: tc.want}
		if !reflect.DeepEqual(got, want) {
			gotJSON, gotErr := json.Marshal(got)
			wantJSON, wantErr := json.Marshal(want)
			t.Errorf("%s %s %s:\n%s\nwant:\n%s (%v, %v)", tc.ecosystem, tc.name, tc.version, gotJSON, wantJSON, gotErr, wantErr)
		}
	}
}

func historyEngine(t testing.TB) *Engine {
	t.Helper()
	key := testKey("history")
	entries := []indexcopy.Entry{
		{
			Ecosystem: indexcopy.NPM, Name: "node-ipc",
			Versions: []indexcopy.Flagged{{Version: "12.0.1"}, {Version: "9.1.6"}, {Version: "9.2.2"}, {Version: "9.2.3"}},
			Ranges:   []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}},
			Records:  []string{"GHSA-8gr3-2gjw-jj7g", "GHSA-97m3-w2cp-4xx6", "MAL-2026-3744"},
			Since:    "2022-03-16", Note: "Embedded malicious code.",
			Incidents: []indexcopy.Incident{
				{Since: "2022-03-16", Records: []string{"GHSA-8gr3-2gjw-jj7g", "GHSA-97m3-w2cp-4xx6"}, Versions: []indexcopy.Flagged{{Version: "9.2.2"}}, Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Title: "Embedded malicious code in node-ipc"},
				{Since: "2026-05-14", Records: []string{"MAL-2026-3744"}, Versions: []indexcopy.Flagged{{Version: "12.0.1"}, {Version: "9.1.6"}, {Version: "9.2.3"}}},
			},
		},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6"}}, Records: []string{"MAL-2026-3608", "GHSA-wx9m-wx4f-4cmg"}, Since: "2026-05-12"},
	}
	e, err := Open(copyOf(t, testHead, entries, key), public(key))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPackageHistoryJSON(t *testing.T) {
	e := historyEngine(t)
	p, err := e.Package("npm", "node-ipc", "9.2.3")
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"node-ipc","version":"9.2.3","answers":[{"ecosystem":"npm","state":"compromised",` +
		`"records":["GHSA-8gr3-2gjw-jj7g","GHSA-97m3-w2cp-4xx6","MAL-2026-3744"],"since":"2022-03-16","note":"Embedded malicious code.",` +
		`"flagged":{"versions":[{"version":"12.0.1"},{"version":"9.1.6"},{"version":"9.2.2"},{"version":"9.2.3"}],"stretches":[{"from":"10.1.1","to":"10.1.3"}]},` +
		`"history":[` +
		`{"since":"2022-03-16","records":["GHSA-8gr3-2gjw-jj7g","GHSA-97m3-w2cp-4xx6"],"title":"Embedded malicious code in node-ipc",` +
		`"flagged":{"versions":[{"version":"9.2.2"}],"stretches":[{"from":"10.1.1","to":"10.1.3"}]}},` +
		`{"since":"2026-05-14","records":["MAL-2026-3744"],"flagged":{"versions":[{"version":"12.0.1"},{"version":"9.1.6"},{"version":"9.2.3"}]},"holds":true}` +
		`]}]}`
	if string(got) != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestPackageHistory(t *testing.T) {
	e := historyEngine(t)
	cases := []struct {
		ecosystem, name, version string
		state                    string
		holds                    []bool
	}{
		{"npm", "node-ipc", "10.1.2", StateCompromised, []bool{true, false}},
		{"npm", "node-ipc", "9.2.2", StateCompromised, []bool{true, false}},
		{"npm", "node-ipc", "12.0.1", StateCompromised, []bool{false, true}},
		{"npm", "node-ipc", "9.1.6", StateCompromised, []bool{false, true}},
		{"npm", "node-ipc", "10.1.3", StateClear, []bool{false, false}},
		{"npm", "node-ipc", "banana", StateUndecided, []bool{false, false}},
		{"npm", "node-ipc", "", StateListed, []bool{false, false}},

		{"pypi", "mistralai", "2.4.6", StateCompromised, []bool{true}},
		{"pypi", "mistralai", "2.4.7", StateClear, []bool{false}},
		{"pypi", "mistralai", "", StateListed, []bool{false}},
	}
	for _, tc := range cases {
		p, err := e.Package(tc.ecosystem, tc.name, tc.version)
		if err != nil || len(p.Answers) != 1 {
			t.Fatalf("%s %s: %v %+v", tc.name, tc.version, err, p)
		}
		a := p.Answers[0]
		if a.State != tc.state || len(a.History) != len(tc.holds) {
			t.Errorf("%s %q: %s with %d incidents, want %s with %d", tc.name, tc.version, a.State, len(a.History), tc.state, len(tc.holds))
			continue
		}
		for i, h := range a.History {
			if h.Holds != tc.holds[i] {
				t.Errorf("%s %q, incident %d: holds %v, want %v", tc.name, tc.version, i+1, h.Holds, tc.holds[i])
			}
		}
	}

	p, err := e.Package("", "mistralai", "")
	if err != nil {
		t.Fatal(err)
	}
	want := []Incident{{Since: "2026-05-12", Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}, Flagged: &Flagged{Versions: []FlaggedVersion{{Version: "2.4.6"}}}}}
	if len(p.Answers) != 2 || p.Answers[0].History != nil || !reflect.DeepEqual(p.Answers[1].History, want) {
		t.Errorf("mistralai, both ecosystems: %+v", p.Answers)
	}

	if records := p.Answers[1].Records; len(records) != 2 || records[0] != "MAL-2026-3608" {
		t.Errorf("the entry's records: %v", records)
	}

	plain, _ := testEngine(t)
	p, err = plain.Package("pypi", "pymocks", "")
	if err != nil || len(p.Answers) != 1 || len(p.Answers[0].History) != 1 || p.Answers[0].History[0].Holds || !p.Answers[0].History[0].Flagged.All {
		t.Errorf("pymocks, no version: %v %+v", err, p)
	}
}

func TestPackageIsWhatALockfileSays(t *testing.T) {
	e, _ := testEngine(t)
	for _, v := range []string{"10.1.0", "10.1.1", "10.1.2", "10.1.3", "banana", "1.0"} {
		lock := strings.ReplaceAll(`{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/node-ipc": {"version": "VERSION"}}}`, "VERSION", v)
		f := e.Lockfile("package-lock.json", []byte(lock))
		p, err := e.Package("npm", "node-ipc", v)
		if err != nil || len(f.Rows) != 1 || len(p.Answers) != 1 {
			t.Fatalf("%s: %v, %+v, %+v", v, err, f, p)
		}
		row, answer := f.Rows[0], p.Answers[0]
		if row.State != answer.State || row.MoveTo != answer.MoveTo || row.Remove != answer.Remove {
			t.Errorf("%s: the row %+v, the answer %+v", v, row, answer)
		}
	}
}

func TestPackageRefusesAQuestionThatCannotBeAsked(t *testing.T) {
	e, _ := testEngine(t)
	cases := []struct{ ecosystem, name, version string }{
		{"cargo", "serde", "1.0.0"},
		{"NPM", "node-ipc", "10.1.1"},
		{"npm ", "node-ipc", "10.1.1"},
		{"pypi\x00", "ctx", "0.2.2"},
		{"npm", "", "1.0.0"},
		{"", "", ""},
		{"npm", strings.Repeat("a", 215), ""},
		{"npm", "node ipc", "10.1.1"},
		{"npm", " node-ipc", "10.1.1"},
		{"npm", "node-ipc\t", "10.1.1"},
		{"npm", "node-ipc\n", "10.1.1"},
		{"npm", "node\x00ipc", "10.1.1"},
		{"npm", "\x1b[31mnode-ipc", "10.1.1"},
		{"npm", "node\u00a0ipc", "10.1.1"},
		{"pypi", "ctx\u0085", "0.2.2"},
		{"npm", "node-ipc", strings.Repeat("1", 129)},
		{"npm", "node-ipc", "10.1.1 "},
		{"npm", "node-ipc", " 10.1.1"},
		{"npm", "node-ipc", "10.1.1\n"},
		{"npm", "node-ipc", "10.1\x7f"},
		{"pypi", "ctx", "0.2.2\u2028"},
	}
	for _, tc := range cases {
		got, err := e.Package(tc.ecosystem, tc.name, tc.version)
		if err == nil {
			t.Errorf("%q %q %q was answered: %+v", tc.ecosystem, tc.name, tc.version, got)
			continue
		}
		if why := err.Error(); why == "" || find.Printable(why) != why {
			t.Errorf("%q %q %q: %q is not words to show", tc.ecosystem, tc.name, tc.version, why)
		}
	}
}
