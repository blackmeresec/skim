package setaside

import (
	"errors"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/lockfile"
)

var today = time.Date(2026, 11, 26, 15, 0, 0, 0, time.UTC)

func TestParseReadsTheFileTheDocumentationShows(t *testing.T) {
	list, err := Parse([]byte("node-ipc@10.1.1\nnote     \"not in the built app\"\nuntil    2027-01-01\n"), today)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != 1 {
		t.Fatalf("%d entries, want 1", len(list.Entries))
	}
	e := list.Entries[0]
	if e.Ecosystem != lockfile.NPM || e.Name != "node-ipc" || e.Version != "10.1.1" || e.Note != "not in the built app" || e.Until != "2027-01-01" || e.Line != 1 {
		t.Errorf("read as %+v", e)
	}
	if e.Shown() != "node-ipc@10.1.1" {
		t.Errorf("shown as %q", e.Shown())
	}
}

func TestParseTakesEveryWayAFileIsWritten(t *testing.T) {
	file := "\ufeff# What this project has looked at and set aside.\r\n" +
		"\r\n" +
		"@scope/pkg@2.0.0-rc.1\r\n" +
		"until\t2026-12-01\r\n" +
		"note\tused in tests only\r\n" +
		"\n\n" +
		"mistralai==2.4.6\n" +
		"  note  \"the build pins the wheel's hash\"  \n" +
		"  until 2026-11-26\n" +
		"# The next block follows with no empty line between.\n" +
		"note@1.0.0\n" +
		"note a package can be named note\n" +
		"until 2027-11-27\n"
	list, err := Parse([]byte(file), today)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range list.Entries {
		got = append(got, e.Ecosystem+" "+e.Shown()+" | "+e.Note+" | "+e.Until)
	}
	want := []string{
		"npm @scope/pkg@2.0.0-rc.1 | used in tests only | 2026-12-01",
		"pypi mistralai==2.4.6 | the build pins the wheel's hash | 2026-11-26",
		"npm note@1.0.0 | a package can be named note | 2027-11-27",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if list.Entries[0].Line != 3 || list.Entries[1].Line != 8 {
		t.Errorf("lines %d and %d, want 3 and 8", list.Entries[0].Line, list.Entries[1].Line)
	}

	for name, file := range map[string]string{"an empty file": "", "only comments": "# nothing yet\n\n# still nothing\n"} {
		list, err := Parse([]byte(file), today)
		if err != nil || len(list.Entries) != 0 {
			t.Errorf("%s: %v, %d entries", name, err, len(list.Entries))
		}
	}
}

func TestAFileWithAnythingWrongSetsNothingAside(t *testing.T) {
	good := "express@4.19.2\nnote fine\nuntil 2026-12-01\n\n"
	cases := map[string]struct{ file, says string }{
		"no note":                     {"node-ipc@10.1.1\nuntil 2027-01-01\n", "line 5: node-ipc@10.1.1 has no note"},
		"no date":                     {"node-ipc@10.1.1\nnote \"fine\"\n", "line 5: node-ipc@10.1.1 has no date"},
		"an empty note":               {"node-ipc@10.1.1\nnote \"\"\nuntil 2027-01-01\n", "line 6: the note for node-ipc@10.1.1 is empty"},
		"a note of spaces":            {"node-ipc@10.1.1\nnote \"   \"\nuntil 2027-01-01\n", "line 6: the note for node-ipc@10.1.1 is empty"},
		"two notes":                   {"node-ipc@10.1.1\nnote a\nnote b\nuntil 2027-01-01\n", "line 7: node-ipc@10.1.1 has two notes"},
		"two dates":                   {"node-ipc@10.1.1\nnote a\nuntil 2027-01-01\nuntil 2027-01-02\n", "line 8: node-ipc@10.1.1 has two dates"},
		"a date that is not one":      {"node-ipc@10.1.1\nnote a\nuntil next year\n", "line 7: the date for node-ipc@10.1.1 is not a date"},
		"a day that does not exist":   {"node-ipc@10.1.1\nnote a\nuntil 2027-02-30\n", "line 7: the date for node-ipc@10.1.1 is not a date"},
		"a date written another way":  {"node-ipc@10.1.1\nnote a\nuntil 01/01/2027\n", "line 7: the date for node-ipc@10.1.1 is not a date"},
		"for good":                    {"node-ipc@10.1.1\nnote a\nuntil 9999-12-31\n", "line 7: the date for node-ipc@10.1.1 is more than a year away"},
		"a year and two days":         {"node-ipc@10.1.1\nnote a\nuntil 2027-11-28\n", "line 7: the date for node-ipc@10.1.1 is more than a year away"},
		"a note above any package":    {"\nnote a\n", "line 6: a note with no package above it"},
		"a date above any package":    {"\nuntil 2027-01-01\n", "line 6: a date with no package above it"},
		"a package with no version":   {"node-ipc\nnote a\nuntil 2027-01-01\n", "line 5: a line that is not a package at a version"},
		"a range of versions":         {"node-ipc@^10.1.0 extra\n", "line 5: a line that is not a package, a note or a date"},
		"every version":               {"node-ipc@\nnote a\nuntil 2027-01-01\n", "line 5: a line that is not a package at a version"},
		"only a version":              {"@10.1.1\nnote a\nuntil 2027-01-01\n", "line 5: a line that is not a package at a version"},
		"the same finding twice":      {"a@1.0.0\nnote a\nuntil 2027-01-01\n\na@1.0.0\nnote b\nuntil 2027-01-01\n", "line 9: a@1.0.0 is set aside twice (first on line 5)"},
		"a key it does not know":      {"a@1.0.0\nnote a\nuntil 2027-01-01\nforever yes\n", "line 8: a line that is not a package, a note or a date"},
		"a control character":         {"a@1.0.0\nnote \x1b[2Jgone\nuntil 2027-01-01\n", "line 6: it has characters in it that are not plain text"},
		"text made to read backwards": {"a@1.0.0\nnote safe\u202eedoc\nuntil 2027-01-01\n", "line 6: it has characters in it that are not plain text"},
		"not text":                    {"a@1.0.0\nnote \xff\xfe\nuntil 2027-01-01\n", "it is not text"},
		"a note too long":             {"a@1.0.0\nnote " + strings.Repeat("a", maxNote+1) + "\nuntil 2027-01-01\n", "line 6: the note for a@1.0.0 is longer"},
		"larger than is read":         {strings.Repeat("# padding\n", MaxFile/10+1), "larger than Skim reads"},
	}
	for name, tc := range cases {
		list, err := Parse([]byte(good+tc.file), today)
		if !errors.Is(err, ErrInvalid) || list != nil {
			t.Errorf("%s: %v, want ErrInvalid and no list", name, err)
			continue
		}
		if !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: it says %q, want it to say %q", name, err, tc.says)
		}
		if strings.ContainsAny(err.Error(), "\x1b\u202e") || strings.Contains(err.Error(), "\xff") {
			t.Errorf("%s: the error carries what was refused: %q", name, err)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for ; n > 0; n /= 10 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
	}
	return string(digits)
}

func TestMoreFindingsThanAreRead(t *testing.T) {
	var file strings.Builder
	for i := range maxEntries + 1 {
		file.WriteString("p" + itoa(i) + "@1.0.0\nnote a\nuntil 2027-01-01\n\n")
	}
	if _, err := Parse([]byte(file.String()), today); !errors.Is(err, ErrInvalid) {
		t.Errorf("%d entries: %v, want ErrInvalid", maxEntries+1, err)
	}
}

func TestAnEntryHoldsThroughItsDateAndNotADayLonger(t *testing.T) {
	list, err := Parse([]byte("a@1.0.0\nnote a\nuntil 2026-11-26\n"), today)
	if err != nil {
		t.Fatal(err)
	}
	e := list.Entries[0]
	for moment, passed := range map[string]bool{
		"2026-11-25T23:59:59Z": false,
		"2026-11-26T00:00:00Z": false,
		"2026-11-26T23:59:59Z": false,
		"2026-11-27T00:00:00Z": true,
		"2027-01-01T12:00:00Z": true,

		"2026-11-26T20:00:00-08:00": true,
	} {
		at, err := time.Parse(time.RFC3339, moment)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.Passed(at); got != passed {
			t.Errorf("at %s: passed %v, want %v", moment, got, passed)
		}
	}
}

func TestFor(t *testing.T) {
	list, err := Parse([]byte("node-ipc@10.1.1\nnote a\nuntil 2027-01-01\n\nFlask_Login==1.0\nnote b\nuntil 2027-01-01\n"), today)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ecosystem, name, version string
		found                    bool
	}{
		{lockfile.NPM, "node-ipc", "10.1.1", true},
		{lockfile.NPM, "node-ipc", "10.1.2", false},
		{lockfile.NPM, "node-ipc", "10.1.1-beta", false},

		{lockfile.NPM, "node-ipc", "", false},
		{lockfile.PyPI, "node-ipc", "10.1.1", false},
		{lockfile.NPM, "Node-IPC", "10.1.1", false},

		{lockfile.PyPI, "flask-login", "1.0", true},
		{lockfile.PyPI, "FLASK.LOGIN", "1.0.0", true},
		{lockfile.PyPI, "flask-login", "1.0.1", false},
		{lockfile.NPM, "flask-login", "1.0", false},
	}
	for _, tc := range cases {
		if _, found := list.For(tc.ecosystem, tc.name, tc.version); found != tc.found {
			t.Errorf("For(%s, %s, %s) found %v, want %v", tc.ecosystem, tc.name, tc.version, found, tc.found)
		}
	}
	var none *List
	if _, found := none.For(lockfile.NPM, "node-ipc", "10.1.1"); found {
		t.Error("no list at all set something aside")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"node-ipc@10.1.1\nnote     \"not in the built app\"\nuntil    2027-01-01\n",
		"a==1\nuntil 2026-12-01\nnote x\n\n@s/p@2\nnote\ty\nuntil\t2027-01-01",
		"note\n", "until\n", "@\n", "a@b@c\n", "a==b==c\n", "\ufeff#\r\n", "a@1\nnote \"\nuntil 2027-01-01",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		list, err := Parse(data, today)
		if err != nil {
			if list != nil {
				t.Fatal("a list came back with an error")
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("an error that is not ErrInvalid: %v", err)
			}
			if !plain(err.Error()) {
				t.Fatalf("the error is not plain text: %q", err)
			}
			return
		}
		for _, e := range list.Entries {
			if !lockfile.PlainField(e.Name) || !lockfile.PlainField(e.Version) || e.Note == "" || !plain(e.Note) || len(e.Note) > maxNote {
				t.Fatalf("kept %+v", e)
			}
			if e.until.After(day(today).Add(MaxAhead)) || e.Until != e.until.Format(dateForm) {
				t.Fatalf("kept the date %q of %+v", e.Until, e)
			}
			if _, found := list.For(e.Ecosystem, e.Name, e.Version); !found {
				t.Fatalf("%s is in the list and For does not find it", e.Shown())
			}
		}
	})
}
