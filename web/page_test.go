package web

import (
	"encoding/json"
	"strings"
	"testing"

	"blackmere.dev/skim/indexcopy"
)

func TestPageJSON(t *testing.T) {
	key := testKey("index")
	page := NewPage(public(key))

	noCopy := `{"ok":false,"error":"no copy of the Index is open yet, so nothing was checked: open one first"}`
	if got := page.Lockfile("requirements.txt", []byte("mistralai==2.4.6\n")); got != noCopy {
		t.Errorf("a lockfile before a copy:\n%s", got)
	}
	if got := page.Package("npm", "node-ipc", "10.1.1"); got != noCopy {
		t.Errorf("a package before a copy:\n%s", got)
	}

	if got, want := page.Open(copyOf(t, testHead, testEntries(), key)), `{"ok":true,"index":{"made":"2026-11-26T22:52:31Z","seq":1764197551,"names":7,"npm":3,"pypi":4}}`; got != want {
		t.Errorf("open:\n%s\nwant:\n%s", got, want)
	}

	want := `{"ok":true,"package":{"name":"node-ipc","version":"10.1.1","answers":[` +
		`{"ecosystem":"npm","state":"compromised","move_to":"10.1.3","records":["GHSA-97m3-w2cp-4xx6"],"since":"2022-03-16","note":"Embedded malicious code.","flagged":{"stretches":[{"from":"10.1.1","to":"10.1.3"}]},` +
		`"history":[{"since":"2022-03-16","records":["GHSA-97m3-w2cp-4xx6"],"title":"Embedded malicious code.","flagged":{"stretches":[{"from":"10.1.1","to":"10.1.3"}]},"holds":true}]},` +
		`{"ecosystem":"pypi","state":"unknown"}]}}`
	if got := page.Package("", "node-ipc", "10.1.1"); got != want {
		t.Errorf("package:\n%s\nwant:\n%s", got, want)
	}

	want = `{"ok":true,"package":{"name":"colors","version":"","answers":[` +
		`{"ecosystem":"npm","state":"listed","records":["GHSA-5rqg-jm4f-cqx7"],"since":"2022-01-10","flagged":{"versions":[{"version":"1.4.44-liberty-2"}],"stretches":[{"from":"1.4.1","to":"1.4.2","through":true}]},` +
		`"history":[{"since":"2022-01-10","records":["GHSA-5rqg-jm4f-cqx7"],"flagged":{"versions":[{"version":"1.4.44-liberty-2"}],"stretches":[{"from":"1.4.1","to":"1.4.2","through":true}]}}]}]}}`
	if got := page.Package("npm", "colors", ""); got != want {
		t.Errorf("package, no version:\n%s\nwant:\n%s", got, want)
	}

	want = `{"ok":true,"package":{"name":"pymocks","version":"1.0","answers":[` +
		`{"ecosystem":"pypi","state":"compromised","remove":true,"records":["MAL-2022-7426"],"since":"2022-06-21","flagged":{"all":true},` +
		`"history":[{"since":"2022-06-21","records":["MAL-2022-7426"],"flagged":{"all":true},"holds":true}]}]}}`
	if got := page.Package("pypi", "pymocks", "1.0"); got != want {
		t.Errorf("package, every version:\n%s\nwant:\n%s", got, want)
	}

	want = `{"ok":true,"package":{"name":"ua-parser-js","version":"0.7.30","answers":[` +
		`{"ecosystem":"npm","state":"clear","records":["GHSA-pjwm-rvh2-c87w"],"since":"2021-10-22","flagged":{"versions":[{"version":"0.7.29","move_to":"0.7.30"},{"version":"0.8.0","move_to":"0.8.1"},{"version":"1.0.0","move_to":"1.0.1"}]},` +
		`"history":[{"since":"2021-10-22","records":["GHSA-pjwm-rvh2-c87w"],"flagged":{"versions":[{"version":"0.7.29","move_to":"0.7.30"},{"version":"0.8.0","move_to":"0.8.1"},{"version":"1.0.0","move_to":"1.0.1"}]}}]}]}}`
	if got := page.Package("npm", "ua-parser-js", "0.7.30"); got != want {
		t.Errorf("package, clear:\n%s\nwant:\n%s", got, want)
	}

	want = `{"ok":true,"lockfile":{"file":"requirements.txt","format":"requirements.txt","packages":2,"checked":2,"no_exact_version":0,"not_from_a_registry":0,"compromised":1,"undecided":0,"exit_code":1,"rows":[` +
		`{"ecosystem":"pypi","name":"mistralai","version":"2.4.6","line":1,"state":"compromised","records":["GHSA-wx9m-wx4f-4cmg","MAL-2026-3608"],"since":"2026-05-12"},` +
		`{"ecosystem":"pypi","name":"requests","version":"2.32.3","line":2,"state":"clear"}]}}`
	if got := page.Lockfile("requirements.txt", []byte("mistralai==2.4.6\nrequests==2.32.3\n")); got != want {
		t.Errorf("lockfile:\n%s\nwant:\n%s", got, want)
	}

	want = `{"ok":false,"error":"\"cargo\" is not an ecosystem Skim knows: ask for \"npm\", \"pypi\", or both"}`
	if got := page.Package("cargo", "serde", "1.0.0"); got != want {
		t.Errorf("a question that cannot be asked:\n%s\nwant:\n%s", got, want)
	}
}

func TestPageKeepsTheCopyUntilAnotherVerifies(t *testing.T) {
	key := testKey("index")
	page := NewPage(public(key))
	if got := page.Open(copyOf(t, testHead, testEntries(), key)); !strings.HasPrefix(got, `{"ok":true,`) {
		t.Fatalf("the first copy: %s", got)
	}
	compromised := `"state":"compromised"`
	if got := page.Package("npm", "node-ipc", "10.1.1"); !strings.Contains(got, compromised) {
		t.Fatalf("node-ipc: %s", got)
	}

	for what, data := range map[string][]byte{
		"another key":    copyOf(t, indexcopy.Head{Made: testHead.Made, Seq: testHead.Seq + 1}, testEntries()[1:], testKey("someone else")),
		"no copy at all": []byte("not a copy"),
		"nothing":        nil,
	} {
		got := page.Open(data)
		var answer struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(got), &answer); err != nil || answer.OK || answer.Error != indexcopy.ErrSignature.Error() {
			t.Errorf("%s: %s (%v)", what, got, err)
		}
		if got := page.Package("npm", "node-ipc", "10.1.1"); !strings.Contains(got, compromised) {
			t.Errorf("after %s was refused, node-ipc: %s", what, got)
		}
	}

	if got := page.Open(copyOf(t, indexcopy.Head{Made: testHead.Made, Seq: testHead.Seq + 1}, testEntries()[1:], key)); !strings.Contains(got, `"names":6`) {
		t.Fatalf("the second copy: %s", got)
	}
	if got := page.Package("npm", "node-ipc", "10.1.1"); !strings.Contains(got, `"state":"unknown"`) {
		t.Errorf("node-ipc, from a copy without it: %s", got)
	}
}

func TestRefuse(t *testing.T) {
	if got, want := Refuse(`a "word" <b>`), `{"ok":false,"error":"a \"word\" \u003cb\u003e"}`; got != want {
		t.Errorf("Refuse: %s, want %s", got, want)
	}
}

func TestCallFailsShut(t *testing.T) {
	if got := Call(func() string { return `{"ok":true}` }); got != `{"ok":true}` {
		t.Errorf("a call that went well: %s", got)
	}
	var nobody *Engine
	for what, call := range map[string]func() string{
		"a panic":            func() string { panic("on purpose") },
		"a nil engine asked": func() string { return Refuse(nobody.Lockfile("yarn.lock", nil).NotChecked) },
		"an index past the end": func() string {
			rows := []Row{}
			return rows[len(rows)].State
		},
	} {
		got := Call(call)
		var answer struct {
			OK    *bool  `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(got), &answer); err != nil || answer.OK == nil || *answer.OK || !strings.HasPrefix(answer.Error, "nothing was checked: ") {
			t.Errorf("%s: %s (%v)", what, got, err)
		}
	}
}
