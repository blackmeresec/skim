package web

import (
	"encoding/json"
	"testing"

	"blackmere.dev/skim/find"
)

func FuzzLockfile(f *testing.F) {
	e, _ := testEngine(f)
	for _, s := range lockSamples(f) {
		f.Add(s.name, s.data)
	}
	f.Add("", []byte{})
	f.Add("/", []byte("mistralai==2.4.6\n"))
	f.Add(`a\`, []byte("mistralai==2.4.6\n"))
	f.Add("requirements.txt", []byte("ctx==banana\nctx==0.2.2\n-e .\nflask\n"))

	f.Fuzz(func(t *testing.T, name string, data []byte) {
		file := e.Lockfile(name, data)
		if _, err := json.Marshal(file); err != nil {
			t.Fatalf("the answer does not marshal: %v", err)
		}
		if file.Rows == nil {
			t.Fatal("rows is nil, and is to be a list")
		}
		if find.Printable(file.File) != file.File {
			t.Fatalf("%q is not safe to print", file.File)
		}
		states := map[string]int{}
		for _, row := range file.Rows {
			states[row.State]++
		}
		if len(file.Rows) != states[StateClear]+states[StateCompromised]+states[StateUndecided] {
			t.Fatalf("a row in a state that is none of the three: %v", states)
		}
		if states[StateCompromised] != file.Compromised || states[StateUndecided] != file.Undecided {
			t.Fatalf("rows %v, and %d compromised, %d undecided", states, file.Compromised, file.Undecided)
		}
		switch file.ExitCode {
		case 0:
			if file.NotChecked != "" || file.Undecided != 0 || file.Compromised != 0 {
				t.Fatalf("exit 0 with %q not checked, %d undecided, %d compromised", file.NotChecked, file.Undecided, file.Compromised)
			}
		case 1:
			if file.Compromised == 0 {
				t.Fatal("exit 1 with nothing compromised")
			}
		case 2:
			if file.Compromised != 0 || (file.NotChecked == "" && file.Undecided == 0) {
				t.Fatalf("exit 2 with %d compromised, %d undecided, and %q not checked", file.Compromised, file.Undecided, file.NotChecked)
			}
		default:
			t.Fatalf("exit %d: it is 0, 1 or 2", file.ExitCode)
		}
	})
}
