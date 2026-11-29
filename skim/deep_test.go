package skim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/machine"
	"blackmere.dev/skim/setaside"
)

func files(t *testing.T, root string, all map[string]string) {
	t.Helper()
	for path, content := range all {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func deepProject(t *testing.T) machine.Env {
	t.Helper()
	project, home := t.TempDir(), t.TempDir()
	entry, err := json.Marshal(map[string]any{
		"key":  "make-fetch-happen:request-cache:https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz",
		"time": time.Date(2022, 3, 16, 10, 0, 0, 0, time.UTC).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	files(t, project, map[string]string{
		"package-lock.json": `{"name":"p","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
			`"":{"name":"p","version":"1.0.0","dependencies":{"ms":"2.1.3"}},` +
			`"node_modules/ms":{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}}}`,
		"node_modules/ms/package.json":       `{"name":"ms","version":"2.1.3"}`,
		"node_modules/node-ipc/package.json": `{"name":"node-ipc","version":"10.1.1"}`,
		".venv/pyvenv.cfg":                   "home = /usr/bin\n",
		".venv/lib/python3.12/site-packages/pymocks-0.0.1.dist-info/METADATA": "Metadata-Version: 2.1\nName: pymocks\nVersion: 0.0.1\n",
		"scripts/setup.sh": "pip install mistralai==2.4.6 requests\n",
	})
	files(t, home, map[string]string{
		".npm/_cacache/index-v5/aa/bb/cc":                        "0000\t" + string(entry) + "\n",
		".cache/uv/archive-v0/abc/six-1.16.0.dist-info/METADATA": "Name: six\nVersion: 1.16.0\n",
	})
	t.Chdir(project)
	return machine.Env{Home: home, Getenv: func(string) string { return "" }, GOOS: "linux", Root: t.TempDir()}
}

func TestDeepRun(t *testing.T) {
	env := deepProject(t)
	r := Run(Options{Copy: testCopy(t), Today: today, Deep: true, Machine: env})
	row := func(label, status string) string { return fmt.Sprintf("  %-36s%s", label, status) }
	two := func(a, b string) string { return fmt.Sprintf("%-26s%s", a, b) }
	want := strings.Join([]string{
		"In this project",
		row("package-lock.json", "✓ clear (1 package)"),
		row(".venv/lib/python3.12/site-packages", "✗ 1 compromised (1 package)"),
		row("node_modules", "✗ 1 compromised (2 packages), 1 left over"),
		row("scripts/setup.sh", "✗ 1 compromised (1 of 2 checked)"),
		"",
		"On this machine",
		row("~/.npm (npm's cache)", "✗ 1 compromised (1 package)"),
		row("~/.cache/uv (uv's cache)", "✓ clear (1 package)"),
		"",
		".venv/lib/python3.12/site-packages",
		two("✗ pymocks==0.0.1", "compromised"),
		two("  remove it", "every version of pymocks is the compromise"),
		two("  installed at", ".venv/lib/python3.12/site-packages/pymocks-0.0.1.dist-info"),
		"",
		"node_modules",
		two("✗ node-ipc@10.1.1", "compromised"),
		two("  move to", "10.1.3"),
		two("  installed at", "node_modules/node-ipc"),
		two("  left over", "package-lock.json no longer names it: it is still installed"),
		"",
		"scripts/setup.sh",
		two("  not checked", "1 with no exact version"),
		two("✗ mistralai==2.4.6", "compromised"),
		two("  move to", "the record names no version"),
		two("  named at", "scripts/setup.sh:1"),
		"",
		"~/.npm (npm's cache)",
		two("✗ node-ipc@10.1.1", "compromised"),
		two("  move to", "10.1.3"),
		two("  downloaded", "2022-03-16, into npm's cache"),
		two("  if it was installed", "its code may have run on this machine"),
		"",
		"4 compromised. Exit code 1.",
	}, "\n") + "\n"
	if got := text(t, r); got != want {
		t.Errorf("printed\n%s\nwant\n%s", got, want)
	}
	if r.ExitCode() != ExitFinding || r.Compromised() != 4 || r.Unchecked() != 0 {
		t.Errorf("exit %d, %d compromised, %d unchecked", r.ExitCode(), r.Compromised(), r.Unchecked())
	}

	var out bytes.Buffer
	if err := JSON(&out, r, testCopy(t)); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Compromised []struct {
			Name, Kind, Where, Lockfile string
			LeftOver                    bool `json:"left_over"`
		} `json:"compromised"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range report.Compromised {
		got = append(got, fmt.Sprintf("%s %s %q in %s left over %v", f.Name, f.Kind, f.Where, f.Lockfile, f.LeftOver))
	}
	wantJSON := []string{
		`pymocks installed ".venv/lib/python3.12/site-packages/pymocks-0.0.1.dist-info" in .venv/lib/python3.12/site-packages left over false`,
		`node-ipc installed "node_modules/node-ipc" in node_modules left over true`,
		`mistralai source "scripts/setup.sh:1" in scripts/setup.sh left over false`,
		`node-ipc cache "downloaded 2022-03-16" in ~/.npm left over false`,
	}
	if !reflect.DeepEqual(got, wantJSON) {
		t.Errorf("JSON\n got %q\nwant %q", got, wantJSON)
	}
}

func TestDeepIsAskedFor(t *testing.T) {
	deepProject(t)
	r := Run(Options{Copy: testCopy(t), Today: today})
	if len(r.Lockfiles) != 1 || r.ExitCode() != ExitClear || isDeep(r) {
		t.Errorf("%d rows, exit %d", len(r.Lockfiles), r.ExitCode())
	}
}

func TestDeepSetAside(t *testing.T) {
	env := deepProject(t)
	aside, err := setaside.Parse([]byte("pymocks==0.0.1\nnote     \"a test fixture, never installed\"\nuntil    2026-12-31\n"), today)
	if err != nil {
		t.Fatal(err)
	}
	r := Run(Options{Copy: testCopy(t), Today: today, Deep: true, Machine: env, Aside: aside})
	if r.Compromised() != 3 || r.SetAside() != 1 {
		t.Errorf("%d compromised, %d set aside", r.Compromised(), r.SetAside())
	}
}

func TestDeepUnreadIsNotChecked(t *testing.T) {
	project := t.TempDir()
	files(t, project, map[string]string{"node_modules/broken/package.json": `{"name":`})
	t.Chdir(project)
	env := machine.Env{Home: t.TempDir(), Getenv: func(string) string { return "" }, GOOS: "linux", Root: t.TempDir()}
	r := Run(Options{Copy: testCopy(t), Today: today, Deep: true, Machine: env})
	if r.Unchecked() != 1 || r.ExitCode() != ExitNotChecked {
		t.Errorf("%d unchecked, exit %d", r.Unchecked(), r.ExitCode())
	}
	if got := text(t, r); !strings.Contains(got, "  not checked             1 whose name and version could not be read") {
		t.Errorf("printed\n%s", got)
	}
}

func TestDeepNothingThere(t *testing.T) {
	t.Chdir(t.TempDir())
	env := machine.Env{Home: t.TempDir(), Getenv: func(string) string { return "" }, GOOS: "linux", Root: t.TempDir()}
	r := Run(Options{Copy: testCopy(t), Today: today, Deep: true, Machine: env})
	want := []string{"This folder has no lockfile, nothing installed and no package named in its source that Skim reads"}
	if !reflect.DeepEqual(r.NotChecked, want) || r.ExitCode() != ExitNotChecked {
		t.Errorf("not checked %q, exit %d", r.NotChecked, r.ExitCode())
	}
}
