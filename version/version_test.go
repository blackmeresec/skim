package version

import (
	"strings"
	"testing"
)

func TestCanonPyPI(t *testing.T) {
	cases := map[string]string{
		"2.4.6":            "2.4.6",
		"1.0":              "1",
		"1.0.0":            "1",
		"0.0":              "0",
		"v1.2.3":           "1.2.3",
		"V1.2.3":           "1.2.3",
		" 1.2.3 ":          "1.2.3",
		"01.02.003":        "1.2.3",
		"1.0a":             "1a0",
		"1.0a1":            "1a1",
		"1.0-ALPHA.1":      "1a1",
		"1.0_beta_2":       "1b2",
		"1.0.RC1":          "1rc1",
		"1.0c1":            "1rc1",
		"1.0pre1":          "1rc1",
		"1.0-preview-3":    "1rc3",
		"1.0-1":            "1.post1",
		"0.1.2-1":          "0.1.2.post1",
		"1.0.post":         "1.post0",
		"1.0.post2":        "1.post2",
		"1.0-rev3":         "1.post3",
		"1.0r4":            "1.post4",
		"1.0dev":           "1.dev0",
		"1.0.dev5":         "1.dev5",
		"1.0a2.post3.dev4": "1a2.post3.dev4",
		"1!2.0":            "1!2",
		"0!2.0":            "2",
		"1.0+Ubuntu_1":     "1+ubuntu.1",
		"1.0+abc-def":      "1+abc.def",

		"0+00":                         "0+0",
		"1.0+007.a_01":                 "1+7.a.1",
		"2026.11.26":                   "2026.11.26",
		"99999999999999999999999999.0": "99999999999999999999999999",

		"Weird": "weird",
		"1.0-":  "1.0-",
		"1..0":  "1..0",
		"1.0+":  "1.0+",
		"==1.0": "==1.0",
		"":      "",

		"1.0Ⱥ": "1.0Ⱥ",
	}
	for in, want := range cases {
		if got := Canon(PyPI, in); got != want {
			t.Errorf("Canon(pypi, %q) = %q, want %q", in, got, want)
		}

		if once := Canon(PyPI, in); Canon(PyPI, once) != once {
			t.Errorf("Canon(pypi, %q) = %q, and folded again %q", in, once, Canon(PyPI, once))
		}
	}

	long := strings.Repeat("1.", 200) + "0"
	if got, want := Canon(PyPI, long), strings.TrimSuffix(long, ".0"); got != want {
		t.Errorf("a long version folded to %q", got)
	}
}

func TestCanonNPM(t *testing.T) {
	for in, want := range map[string]string{"10.1.1": "10.1.1", "1.0": "1.0", "1.0.0": "1.0.0", "v1.0.0": "v1.0.0", " 1.0.0 ": " 1.0.0 ", "1.0.0-RC.1": "1.0.0-RC.1"} {
		if got := Canon(NPM, in); got != want {
			t.Errorf("Canon(npm, %q) = %q, want %q", in, got, want)
		}
	}
}

func ascending(t *testing.T, ecosystem string, list []string) {
	t.Helper()
	for i, a := range list {
		for j, b := range list {
			got, ok := Compare(ecosystem, a, b)
			if !ok {
				t.Errorf("Compare(%s, %q, %q): not ordered", ecosystem, a, b)
				continue
			}
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if sign(got) != want {
				t.Errorf("Compare(%s, %q, %q) = %d, want sign %d", ecosystem, a, b, got, want)
			}
		}
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func TestCompareNPM(t *testing.T) {
	ascending(t, NPM, []string{"1.0.0", "2.0.0", "2.1.0", "2.1.1"})
	ascending(t, NPM, []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"})

	ascending(t, NPM, []string{"10.1.1", "10.1.2", "10.1.3", "10.1.10", "10.2.0", "10.10.0", "11.0.0", "100.0.0", "99999999999999999999999.0.0"})

	ascending(t, NPM, []string{"1.0.0-0", "1.0.0-1", "1.0.0-9", "1.0.0-10", "1.0.0-A", "1.0.0-a", "1.0.0-a.0", "1.0.0-a-", "1.0.0-b"})

	same := [][2]string{
		{"1.0.0", "1.0.0"},

		{"1.0.0+build.1", "1.0.0+build.2"},
		{"1.0.0-rc.1+a", "1.0.0-rc.1"},

		{"1.0.0-" + strings.Repeat("a", 250), "1.0.0-" + strings.Repeat("a", 250)},
	}
	for _, pair := range same {
		if got, ok := Compare(NPM, pair[0], pair[1]); !ok || got != 0 {
			t.Errorf("Compare(npm, %q, %q) = %d, %v; want 0, true", pair[0], pair[1], got, ok)
		}
	}

	for _, bad := range []string{"", "1", "1.0", "v1.0.0", "=1.0.0", "01.0.0", "1.00.0", "1.0.0-", "1.0.0-01", "1.0.0-a..b", "1.0.0+", "1.0.0 beta", "1.0.0-β", "latest", "1.0.0.0", "-1.0.0", " 1.2.3", "1.2.3 ", "1.2.3\n", "1.0.0-" + strings.Repeat("a", 251)} {
		if _, ok := Compare(NPM, bad, "1.0.0"); ok {
			t.Errorf("Compare(npm, %q, 1.0.0): ordered, and it is not a version", bad)
		}
		if _, ok := Compare(NPM, "1.0.0", bad); ok {
			t.Errorf("Compare(npm, 1.0.0, %q): ordered, and it is not a version", bad)
		}
	}
}

func TestComparePyPI(t *testing.T) {
	ascending(t, PyPI, []string{
		"1.dev0", "1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12",
		"1.0b1.dev456", "1.0b2", "1.0b2.post345.dev456", "1.0b2.post345",
		"1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0+abc.7", "1.0+5",
		"1.0.post456.dev34", "1.0.post456", "1.0.15", "1.1.dev1",
	})

	ascending(t, PyPI, []string{"0.9", "1.0", "1.0.1", "1.1", "1.10", "2.0", "2026.11.26", "1!0.1", "2!0"})

	ascending(t, PyPI, []string{"0.1.2", "0.1.2-1", "0.1.4", "0.2.2", "0.2.6"})

	ascending(t, PyPI, []string{"1.0", "1.0+a", "1.0+a.1", "1.0+b", "1.0+1", "1.0+2", "1.0+10", "1.0+10.a"})

	same := [][2]string{
		{"1.0", "1.0.0"},
		{"1.0", "v1"},
		{"1.0a1", "1.0-ALPHA.1"},
		{"1.0-1", "1.0.post1"},
		{"1.0rc1", "1.0c1"},
		{"1.0dev", "1.0.dev0"},
		{"0!1.0", "1.0"},
		{"1.0+ABC_1", "1.0+abc.1"},
		{"0+0", "0+00"},
		{"1.0+abc.007", "1.0+abc.7"},
		{"01.02", "1.2"},
	}
	for _, pair := range same {
		if got, ok := Compare(PyPI, pair[0], pair[1]); !ok || got != 0 {
			t.Errorf("Compare(pypi, %q, %q) = %d, %v; want 0, true", pair[0], pair[1], got, ok)
		}

		if Canon(PyPI, pair[0]) != Canon(PyPI, pair[1]) {
			t.Errorf("Canon: %q and %q are one version and fold to %q and %q", pair[0], pair[1], Canon(PyPI, pair[0]), Canon(PyPI, pair[1]))
		}
	}

	for _, bad := range []string{"", "abc", "1.0-", "1..0", "1.0+", "==1.0", "1.0 a", "1.0Ⱥ", "1.0.*"} {
		if _, ok := Compare(PyPI, bad, "1.0"); ok {
			t.Errorf("Compare(pypi, %q, 1.0): ordered, and it is not a version", bad)
		}
	}

	if got, ok := Compare(PyPI, strings.Repeat("1.", 200)+"0", "1.0"); !ok || got <= 0 {
		t.Errorf("a long version against 1.0: %d, %v", got, ok)
	}
	if got, ok := Compare(PyPI, "\t1.0 \x1f", "1"); !ok || got != 0 {
		t.Errorf("a version with space around it against itself: %d, %v", got, ok)
	}
}

func TestCompareKnowsOnlyItsEcosystems(t *testing.T) {
	if _, ok := Compare("cargo", "1.0.0", "1.0.0"); ok {
		t.Error("an ecosystem this package does not know was ordered")
	}
}

func FuzzCompare(f *testing.F) {
	for _, pair := range [][2]string{{"1.0.0", "1.0.0-rc.1"}, {"1.0a1", "1.0.dev0"}, {"0.1.2-1", "0.1.2.post1"}, {"1!2.0+a", "1.0+B_1"}, {"", "\x00"}, {"10.1.1", "10.1.10"}} {
		f.Add(pair[0], pair[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, ecosystem := range []string{NPM, PyPI} {
			ab, okAB := Compare(ecosystem, a, b)
			ba, okBA := Compare(ecosystem, b, a)
			if okAB != okBA || sign(ab) != -sign(ba) {
				t.Fatalf("%s: %q against %q is %d (%v), and the other way %d (%v)", ecosystem, a, b, ab, okAB, ba, okBA)
			}
			if self, ok := Compare(ecosystem, a, a); ok && self != 0 {
				t.Fatalf("%s: %q does not equal itself", ecosystem, a)
			}
			once := Canon(ecosystem, a)
			if Canon(ecosystem, once) != once {
				t.Fatalf("%s: Canon(%q) = %q, and again %q", ecosystem, a, once, Canon(ecosystem, once))
			}
			if len(once) > len(a)+16 {
				t.Fatalf("%s: folding %q grew it to %q", ecosystem, a, once)
			}
			if ecosystem == PyPI && okAB {
				if (ab == 0) != (Canon(PyPI, a) == Canon(PyPI, b)) {
					t.Fatalf("pypi: %q and %q: order says %d, and they fold to %q and %q", a, b, ab, Canon(PyPI, a), Canon(PyPI, b))
				}
			}
		}
	})
}
