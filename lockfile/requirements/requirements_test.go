package requirements

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"blackmere.dev/skim/lockfile"
)

type result struct {
	packages    []lockfile.Package
	unpinned    int
	notRegistry int
}

func expect(t *testing.T, data []byte, want result) {
	t.Helper()
	got, err := Read(data)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !slices.Equal(got.Packages, want.packages) {
		t.Errorf("packages:\n got %+v\nwant %+v", got.Packages, want.packages)
	}
	if got.Unpinned != want.unpinned {
		t.Errorf("unpinned: got %d, want %d", got.Unpinned, want.unpinned)
	}
	if got.NotRegistry != want.notRegistry {
		t.Errorf("not from a registry: got %d, want %d", got.NotRegistry, want.notRegistry)
	}
	if got.Format != "requirements.txt" {
		t.Errorf("format: got %q", got.Format)
	}
}

func expectError(t *testing.T, data []byte, target error) {
	t.Helper()
	got, err := Read(data)
	if !errors.Is(err, target) {
		t.Fatalf("Read: got %v, want %v", err, target)
	}
	if len(got.Packages) != 0 || got.Unpinned != 0 || got.NotRegistry != 0 || got.Format != "" {
		t.Errorf("an error came with a result: %+v", got)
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

func pypi(name, version string, line int) lockfile.Package {
	return lockfile.Package{Ecosystem: lockfile.PyPI, Name: name, Version: version, Line: line}
}

func from(host string, packages ...lockfile.Package) []lockfile.Package {
	for i := range packages {
		packages[i].From = lockfile.OtherRegistry
		packages[i].Registry = host
	}
	return packages
}

func freeze(shift int) []lockfile.Package {
	return []lockfile.Package{
		pypi("Flask", "3.1.3", 6+shift),
		pypi("Jinja2", "3.1.6", 9+shift),
		pypi("MarkupSafe", "3.0.4", 10+shift),
		pypi("Werkzeug", "3.1.9", 17+shift),
		pypi("annotated-types", "0.8.0", 1+shift),
		pypi("blinker", "1.9.0", 2+shift),
		pypi("certifi", "2026.11.20", 3+shift),
		pypi("charset-normalizer", "3.5.3", 4+shift),
		pypi("click", "8.5.1", 5+shift),
		pypi("idna", "3.20", 7+shift),
		pypi("itsdangerous", "2.2.0", 8+shift),
		pypi("pydantic", "2.14.4", 11+shift),
		pypi("pydantic_core", "2.50.5", 12+shift),
		pypi("requests", "2.34.2", 13+shift),
		pypi("typing-inspection", "0.4.5", 14+shift),
		pypi("typing_extensions", "4.16.0", 15+shift),
		pypi("urllib3", "2.8.0", 16+shift),
	}
}

func pipCompile() []lockfile.Package {
	return []lockfile.Package{
		pypi("blinker", "1.9.0", 9),
		pypi("certifi", "2026.11.20", 12),
		pypi("charset-normalizer", "3.5.3", 15),
		pypi("click", "8.5.1", 188),
		pypi("flask", "3.1.3", 191),
		pypi("idna", "3.20", 194),
		pypi("itsdangerous", "2.2.0", 197),
		pypi("jinja2", "3.1.6", 200),
		pypi("markupsafe", "3.0.4", 203),
		pypi("requests", "2.34.2", 358),
		pypi("urllib3", "2.8.0", 361),
		pypi("werkzeug", "3.1.9", 364),
	}
}

func TestSamples(t *testing.T) {
	tests := []struct {
		file string
		want result
	}{
		{"pip-freeze.txt", result{packages: freeze(0)}},

		{"pip-compile-hashes.txt", result{packages: pipCompile()}},

		{"uv-pip-compile-hashes.txt", result{packages: []lockfile.Package{
			pypi("blinker", "1.9.0", 5),
			pypi("certifi", "2026.11.20", 9),
			pypi("charset-normalizer", "3.5.3", 13),
			pypi("click", "8.5.1", 187),
			pypi("flask", "3.1.3", 191),
			pypi("idna", "3.20", 195),
			pypi("itsdangerous", "2.2.0", 199),
			pypi("jinja2", "3.1.6", 203),
			pypi("markupsafe", "3.0.4", 207),
			pypi("requests", "2.34.2", 363),
			pypi("urllib3", "2.8.0", 367),
			pypi("werkzeug", "3.1.9", 371),
		}}},

		{"poetry-export-hashes.txt", result{packages: []lockfile.Package{
			pypi("blinker", "1.9.0", 1),
			pypi("certifi", "2026.11.20", 4),
			pypi("charset-normalizer", "3.5.3", 7),
			pypi("click", "8.1.8", 180),
			pypi("colorama", "0.4.6", 183),
			pypi("flask", "3.1.3", 186),
			pypi("idna", "3.20", 189),
			pypi("importlib-metadata", "8.7.1", 192),
			pypi("itsdangerous", "2.2.0", 195),
			pypi("jinja2", "3.1.6", 198),
			pypi("markupsafe", "3.0.4", 201),
			pypi("requests", "2.32.5", 353),
			pypi("urllib3", "2.6.3", 356),
			pypi("werkzeug", "3.1.9", 359),
			pypi("zipp", "3.23.1", 362),
		}}},

		{"hand-mixed.txt", result{
			packages: []lockfile.Package{
				pypi("Django", "5.1.4", 12),
				pypi("certifi", "2026.11.20", 16),
				pypi("packaging", "24.2", 14),
				pypi("pandas", "2.2.3", 13),
				pypi("requests", "2.32.3", 11),
				pypi("typing_extensions", "4.12.2", 15),
			},
			unpinned:    7,
			notRegistry: 8,
		}},
		{"hand-internal-index.txt", result{packages: from("pypi.internal.example", freeze(1)...)}},
		{"hand-compromised.txt", result{packages: []lockfile.Package{
			pypi("Flask", "3.1.3", 7),
			pypi("Jinja2", "3.1.6", 10),
			pypi("MarkupSafe", "3.0.4", 11),
			pypi("Werkzeug", "3.1.9", 19),
			pypi("annotated-types", "0.8.0", 1),
			pypi("blinker", "1.9.0", 2),
			pypi("certifi", "2026.11.20", 3),
			pypi("charset-normalizer", "3.5.3", 4),
			pypi("click", "8.5.1", 5),
			pypi("ctx", "0.2.2", 6),
			pypi("idna", "3.20", 8),
			pypi("itsdangerous", "2.2.0", 9),
			pypi("mistralai", "2.4.6", 12),
			pypi("pydantic", "2.14.4", 13),
			pypi("pydantic_core", "2.50.5", 14),
			pypi("requests", "2.34.2", 15),
			pypi("typing-inspection", "0.4.5", 16),
			pypi("typing_extensions", "4.16.0", 17),
			pypi("urllib3", "2.8.0", 18),
		}}},
	}
	for _, test := range tests {
		t.Run(test.file, func(t *testing.T) {
			expect(t, sample(t, test.file), test.want)
		})
	}
}

func TestWindowsCopies(t *testing.T) {
	windows := func(data []byte) []byte {
		return []byte("\uFEFF" + strings.ReplaceAll(string(data), "\n", "\r\n"))
	}
	t.Run("freeze, with trailing white space", func(t *testing.T) {
		data := strings.ReplaceAll(string(sample(t, "pip-freeze.txt")), "\n", " \t \n")
		expect(t, windows([]byte(data)), result{packages: freeze(0)})
	})
	t.Run("pip-compile", func(t *testing.T) {
		expect(t, windows(sample(t, "pip-compile-hashes.txt")), result{packages: pipCompile()})
	})
}

func TestKindsOfLine(t *testing.T) {
	flask := pypi("flask", "3.1.3", 2)

	pinned := func(name, version string) result {
		p := pypi(name, version, 1)
		if name < flask.Name {
			return result{packages: []lockfile.Package{p, flask}}
		}
		return result{packages: []lockfile.Package{flask, p}}
	}
	unpinned := result{packages: []lockfile.Package{flask}, unpinned: 1}
	notRegistry := result{packages: []lockfile.Package{flask}, notRegistry: 1}
	nothing := result{packages: []lockfile.Package{flask}}
	tests := []struct {
		line string
		want result
	}{
		{"requests==2.32.3", pinned("requests", "2.32.3")},
		{"Requests==2.32.3", pinned("Requests", "2.32.3")},
		{"requests == 2.32.3", pinned("requests", "2.32.3")},
		{"requests\t==\t2.32.3", pinned("requests", "2.32.3")},
		{"requests==\u00a02.32.3", pinned("requests", "2.32.3")},
		{"requests==\x1f2.32.3\x1f", pinned("requests", "2.32.3")},
		{"requests===2.32.3", pinned("requests", "2.32.3")},
		{"requests (==2.32.3)", pinned("requests", "2.32.3")},
		{"requests[socks,  security] == 2.32.3", pinned("requests", "2.32.3")},
		{"requests[] == 2.32.3", pinned("requests", "2.32.3")},
		{"requests==2.32.3,", pinned("requests", "2.32.3")},
		{"requests==2.32.3;python_version>'3'", pinned("requests", "2.32.3")},
		{"requests==2.32.3 ; extra == 'socks'", pinned("requests", "2.32.3")},
		{"requests==2.32.3 --hash=sha256:abc --config-settings=a=b", pinned("requests", "2.32.3")},

		{"requests==v2.32.3", pinned("requests", "v2.32.3")},
		{"requests==1!2.0", pinned("requests", "1!2.0")},
		{"requests==2.0rc1", pinned("requests", "2.0rc1")},
		{"requests==2.0.post1.dev3", pinned("requests", "2.0.post1.dev3")},
		{"requests==2.0-1", pinned("requests", "2.0-1")},
		{"requests==2.32.3+ubuntu.1", pinned("requests", "2.32.3+ubuntu.1")},
		{"requests===weird", pinned("requests", "weird")},

		{"requests", unpinned},
		{"requests[socks]", unpinned},
		{"requests ; python_version < '3'", unpinned},
		{"requests>=2", unpinned},
		{"requests>2", unpinned},
		{"requests<=3", unpinned},
		{"requests<3", unpinned},
		{"requests~=2.0", unpinned},
		{"requests!=2.0", unpinned},
		{"requests (>=2)", unpinned},
		{"requests==2.*", unpinned},
		{"requests>=2,<3", unpinned},

		{"requests==", unpinned},
		{"requests==${VERSION}", unpinned},
		{"${PACKAGE}==2.0", unpinned},
		{"requests=2.0", unpinned},
		{"requests>=2.0.*", unpinned},
		{"requests-==2.0", unpinned},

		{"requests_==2.0", unpinned},

		{"-e .", notRegistry},
		{"-e.", notRegistry},
		{"--editable=.", notRegistry},
		{"--edit ./libs/tool", notRegistry},
		{"-e git+https://github.com/pallets/click.git#egg=click", notRegistry},
		{"git+ssh://git@github.com/psf/black.git", notRegistry},
		{"svn+https://svn.example.org/repo#egg=thing", notRegistry},
		{"bzr+lp:thing", notRegistry},
		{"hg+ssh://hg.example.org/thing", notRegistry},
		{"ftp://ftp.example.org/thing-1.0.tar.gz", notRegistry},
		{"HTTPS://files.example.org/thing-1.0.tar.gz", notRegistry},
		{"./vendor/thing", notRegistry},
		{"../shared", notRegistry},
		{"/opt/src/thing", notRegistry},
		{`C:\src\thing`, notRegistry},
		{".", notRegistry},
		{"thing-1.0.tar.gz", notRegistry},
		{"thing-1.0-py3-none-any.whl", notRegistry},
		{"./dist/thing-1.0-py3-none-any.whl[extra]", notRegistry},
		{"thing @ file:///opt/src/thing", notRegistry},
		{"thing[extra] @ git+https://git.example.org/thing.git", notRegistry},
		{"thing@https://files.example.org/thing.zip", notRegistry},

		{"-r other.txt", nothing},
		{"-rother.txt", nothing},
		{"--requirement other.txt", nothing},
		{"-c constraints.txt", nothing},
		{"--constraint=constraints.txt", nothing},
		{"-f ./wheels", nothing},
		{"--find-links https://files.example.org/wheels/", nothing},
		{"--no-binary :all:", nothing},
		{"--only-binary=:all:", nothing},
		{"--prefer-binary", nothing},
		{"--require-hashes", nothing},
		{"--no-require-hashes", nothing},
		{"--all-releases :all:", nothing},
		{"--only-final=:all:", nothing},
		{"--pre", nothing},
		{"--trusted-host files.example.org", nothing},
		{"--use-feature truststore", nothing},
		{"-C key=value", nothing},
		{"--no-index", nothing},
		{"--pre --prefer-binary --only-binary :all:", nothing},
		{"--hash=sha256:abc", nothing},
		{"--pre ctx==0.2.2", nothing},
		{"- item", nothing},

		{"--no-such-option", nothing},
		{"--global-option=--quiet", nothing},
		{"--e .", nothing},
		{"-e", nothing},
		{"--pre=yes", nothing},
		{"-r 'other.txt", nothing},
		{"   # a comment", nothing},
		{"", nothing},
	}
	for _, test := range tests {
		t.Run(test.line, func(t *testing.T) {
			expect(t, []byte(test.line+"\nflask==3.1.3\n"), test.want)
		})
	}

	t.Run("-e after a requirement", func(t *testing.T) {
		expect(t, []byte("requests==2.32.3 -e ./x\n"), result{packages: []lockfile.Package{pypi("requests", "2.32.3", 1)}})
	})
}

func TestPinWithOtherClauses(t *testing.T) {
	ctx := func(version string) result {
		return result{packages: []lockfile.Package{pypi("ctx", version, 1)}}
	}
	unpinned := result{unpinned: 1}
	tests := []struct {
		line string
		want result
	}{
		{"ctx==0.2.2,>=0", ctx("0.2.2")},
		{"ctx>=0, ==0.2.2 ,<1", ctx("0.2.2")},
		{"ctx (<1,==0.2.2)", ctx("0.2.2")},
		{"ctx==0.2.2,!=0.2.2", ctx("0.2.2")},
		{"ctx==0.2.2,==1.*", ctx("0.2.2")},
		{"ctx===0.2.2,>=0", ctx("0.2.2")},
		{"ctx==0.2.2,==0.2.2", ctx("0.2.2")},
		{"ctx==0.2.2, == 0.2.2", ctx("0.2.2")},
		{"ctx===0.2.2,===0.2.2,", ctx("0.2.2")},

		{"ctx==0.2.2,==0.2.2.0", ctx("0.2.2")},
		{"ctx==0.2.2,==V0.2.2", ctx("0.2.2")},
		{"ctx==0.2.2,==0.02.2", ctx("0.2.2")},
		{"ctx==0.2.2,==0!0.2.2", ctx("0.2.2")},
		{"ctx==0.2.2,===0.2.2", ctx("0.2.2")},
		{"ctx==1.0rc1,==1.0-RC.1,==1.0c1,==1.0pre1,==1.0preview01", ctx("1.0rc1")},
		{"ctx==1.0.post1,==1.0-1,==1.0rev1,==1.0.r1,==1.0_post_1", ctx("1.0.post1")},
		{"ctx==1.0.dev0,==1.0dev", ctx("1.0.dev0")},
		{"ctx==1.0a0,==1.0alpha,==1.0.a", ctx("1.0a0")},
		{"ctx==1.0+Ubuntu-01,==1.0+ubuntu.1", ctx("1.0+Ubuntu-01")},

		{"ctx==0.2.2,==0.2.3", unpinned},
		{"ctx==0.2.2,===0.2.3", unpinned},
		{"ctx==1!0.2.2,==0.2.2", unpinned},
		{"ctx==1.0a1,==1.0b1", unpinned},
		{"ctx===weird,==1.0", unpinned},

		{"ctx==1.0,==1.0+local", unpinned},

		{"ctx==1.*", unpinned},
		{"ctx==1.*,>=1.0", unpinned},
		{"ctx>=0,<1", unpinned},
	}
	for _, test := range tests {
		t.Run(test.line, func(t *testing.T) {
			expect(t, []byte(test.line+"\n"), test.want)
		})
	}
}

func TestIndexes(t *testing.T) {
	const internal = "pypi.internal.example"
	tests := []struct {
		name    string
		options string
		host    string
	}{
		{"none", "", ""},
		{"index-url", "--index-url https://pypi.internal.example/simple", internal},
		{"index-url=", "--index-url=https://pypi.internal.example/simple", internal},
		{"-i", "-i https://pypi.internal.example/simple", internal},
		{"-i joined", "-ihttps://pypi.internal.example/simple", internal},
		{"shortened", "--ind https://pypi.internal.example/simple", internal},
		{"pypi-url", "--pypi-url https://pypi.internal.example/simple", internal},
		{"quoted", `--index-url "https://pypi.internal.example/simple"`, internal},
		{"capitals", "--index-url HTTPS://PyPI.Internal.Example/simple", internal},
		{"port", "--index-url https://pypi.internal.example:8443/simple", internal + ":8443"},
		{"extra-index-url", "--extra-index-url https://pypi.internal.example/simple", internal},
		{"extra shortened", "--extra https://pypi.internal.example/simple", internal},
		{"pypi.org", "--index-url https://pypi.org/simple", ""},
		{"pypi.org as extra", "--extra-index-url https://pypi.org/simple", ""},
		{"index-url takes the place of extras before it", "--extra-index-url https://a.example/simple\n--index-url https://pypi.org/simple", ""},
		{"extra after pypi.org", "--index-url https://pypi.org/simple\n--extra-index-url https://b.example/simple", "b.example"},
		{"first of two", "--index-url https://a.example/simple\n--extra-index-url https://b.example/simple", "a.example"},
		{"no-index first", "--no-index\n--index-url https://a.example/simple", ""},
		{"no-index after", "--index-url https://a.example/simple\n--no-index", ""},
		{"no-index on the same line", "--index-url https://a.example/simple --no-index", ""},
		{"a local folder", "--index-url file:///srv/simple", ""},
		{"ambiguous", "--e https://a.example/simple", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packages := []lockfile.Package{pypi("requests", "2.32.3", strings.Count(test.options, "\n")+2)}
			if test.host != "" {
				packages = from(test.host, packages...)
			}
			expect(t, []byte(test.options+"\nrequests==2.32.3\n"), result{packages: packages})
		})
	}
	t.Run("after the requirements", func(t *testing.T) {
		expect(t, []byte("requests==2.32.3\n--index-url https://a.example/simple\n"),
			result{packages: from("a.example", pypi("requests", "2.32.3", 1))})
	})
	t.Run("on a requirement line", func(t *testing.T) {
		expect(t, []byte("requests==2.32.3 --index-url https://a.example/simple\n"),
			result{packages: []lockfile.Package{pypi("requests", "2.32.3", 1)}})
	})
}

func TestRepeats(t *testing.T) {
	expect(t, []byte("flask==3.1.3\nrequests==2.32.3\nflask==3.1.3\nflask==3.1.2\n"), result{packages: []lockfile.Package{
		pypi("flask", "3.1.2", 4),
		pypi("flask", "3.1.3", 1),
		pypi("requests", "2.32.3", 2),
	}})
}

func TestNotThisFormat(t *testing.T) {
	tests := map[string]string{
		"package.json": "{\n  \"name\": \"site\",\n  \"dependencies\": {\n    \"lodash\": \"^4.17.21\"\n  }\n}\n",
		"pyproject.toml": "# Build settings\n[project]\nname = \"sample\"\nversion = \"0.1.0\"\n" +
			"requires-python = \">=3.9\"\ndependencies = [\"requests\", \"flask\"]\n\n[tool.poetry]\npackage-mode = false\n",
		"only NUL": "\x00\x00\x00",
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			expectError(t, []byte(data), lockfile.ErrNotThisFormat)
		})
	}
}
