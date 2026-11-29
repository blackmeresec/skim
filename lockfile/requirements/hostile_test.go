package requirements

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"blackmere.dev/skim/lockfile"
)

func utf16File(text string, order binary.AppendByteOrder) []byte {
	data := order.AppendUint16(nil, 0xFEFF)
	for _, unit := range utf16.Encode([]rune(text)) {
		data = order.AppendUint16(data, unit)
	}
	return data
}

func TestEmptyAndComments(t *testing.T) {
	for name, data := range map[string]string{
		"empty":           "",
		"blank lines":     "\n \n\t\r\n",
		"only comments":   "# one\n   # two\n#\n\t# three \\\n",
		"byte order mark": "\uFEFF",
		"backslashes":     "\\\\\\",
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, []byte(data), result{})
		})
	}
}

func TestLongLines(t *testing.T) {
	const tenMB = 10 << 20
	flask := pypi("flask", "3.1.3", 2)
	tests := []struct {
		name string
		data string
		want result
	}{
		{"a name of 10 MB", strings.Repeat("a", tenMB) + "==1.0\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a version of 10 MB", "requests===" + strings.Repeat("1", tenMB) + "\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a comment of 10 MB", "#" + strings.Repeat("x", tenMB) + "\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask}}},
		{"hashes of 10 MB", "requests==2.32.3 " + strings.Repeat(" --hash=sha256:00", tenMB/17) + "\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 1)}}},
		{"a name of 10,000 characters", strings.Repeat("n", 10_000) + "==1.0\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a name as long as a field may be", strings.Repeat("n", lockfile.MaxField) + "==1.0\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask, pypi(strings.Repeat("n", lockfile.MaxField), "1.0", 1)}}},
		{"a name one longer", strings.Repeat("n", lockfile.MaxField+1) + "==1.0\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a version one longer", "requests===" + strings.Repeat("1", lockfile.MaxField+1) + "\nflask==3.1.3\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			start := time.Now()
			expect(t, []byte(test.data), test.want)
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
	t.Run("a line of 10 MB that is nothing", func(t *testing.T) {
		expectError(t, bytes.Repeat([]byte("{"), tenMB), lockfile.ErrNotThisFormat)
	})
}

func TestContinuations(t *testing.T) {
	const hash = "    --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f"
	flask := pypi("flask", "3.1.3", 1)
	tests := []struct {
		name string
		data string
		want result
	}{
		{"a backslash on the last line", "flask==3.1.3 \\",
			result{packages: []lockfile.Package{flask}}},
		{"a backslash alone on the last line", "flask==3.1.3\n\\",
			result{packages: []lockfile.Package{flask}}},
		{"a name cut in two", "fla\\\nsk==3.1.3\n",
			result{packages: []lockfile.Package{flask}}},

		{"backslashes at both ends", "\\\\flask==3.1.3\\\n",
			result{packages: []lockfile.Package{flask}}},
		{"a comment ends it", "flask==3.1.3 \\\n# via requests \\\nrequests==2.32.3\n",
			result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 3)}}},
		{"100,000 lines of hashes joined into one",
			"flask==3.1.3 \\\n" + strings.Repeat(hash+" \\\n", 100_000) + hash + "\nrequests==2.32.3\n",
			result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 100_003)}}},
		{"100,000 lines joined into one name",
			strings.Repeat("a\\\n", 100_000) + "==1.0\nflask==3.1.3\n",
			result{packages: []lockfile.Package{pypi("flask", "3.1.3", 100_002)}, unpinned: 1}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			start := time.Now()
			expect(t, []byte(test.data), test.want)
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

func TestSmuggled(t *testing.T) {
	flask := pypi("flask", "3.1.3", 1)
	tests := []struct {
		name string
		data string
		want result
	}{
		{"a NUL in a name", "flask==3.1.3\nreque\\\nsts\x00==2.0\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a NUL in a version", "flask==3.1.3\nrequests===2.0\\\n\x00\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"an escape sequence in a version", "flask==3.1.3\nrequests===2.0\\\n\x1b[31m\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"an escape sequence in a name", "flask==3.1.3\nreq\\\n\x1b]0;title\x07uests==2.0\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a delete in a name", "flask==3.1.3\nreq\x7fuests==2.0\n",
			result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a line separator after a continued version", "flask==3.1.3\nrequests===2.0\\\n\u2028evil\n",
			result{packages: []lockfile.Package{flask, pypi("requests", "2.0", 2)}, unpinned: 1}},
		{"a carriage return after a continued version", "flask==3.1.3\nrequests===2.0\\\n\revil\n",
			result{packages: []lockfile.Package{flask, pypi("requests", "2.0", 2)}, unpinned: 1}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expect(t, []byte(test.data), test.want)
		})
	}
}

func TestLineBreaks(t *testing.T) {
	for name, line := range map[string]string{
		"carriage return":     "\r",
		"vertical tab":        "\v",
		"form feed":           "\f",
		"file separator":      "\x1c",
		"group separator":     "\x1d",
		"record separator":    "\x1e",
		"next line, U+0085":   "\u0085",
		"line separator":      "\u2028",
		"paragraph separator": "\u2029",
	} {
		t.Run(name, func(t *testing.T) {
			expect(t, []byte("flask==3.1.3"+line+"ctx==0.2.2\n"), result{packages: []lockfile.Package{
				pypi("ctx", "0.2.2", 2),
				pypi("flask", "3.1.3", 1),
			}})
		})
	}
	t.Run("a comment after a no-break space", func(t *testing.T) {
		expect(t, []byte("ctx==0.2.2\u00a0# pinned\n"), result{packages: []lockfile.Package{pypi("ctx", "0.2.2", 1)}})
	})
}

func TestVersionClauses(t *testing.T) {
	flask := pypi("flask", "3.1.3", 1)
	tests := []struct {
		name string
		line string
		want result
	}{
		{"== with nothing after it", "requests==", result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"two == without a comma", "requests== 1.0 == 2.0", result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"a wildcard", "requests==1.0.*", result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"=== with nothing after it", "requests===", result{packages: []lockfile.Package{flask}, unpinned: 1}},
		{"=== anything", "requests===weird", result{packages: []lockfile.Package{flask, pypi("requests", "weird", 2)}}},
		{"a ; in quotes in a marker", `requests==2.32.3 ; platform_machine == "x;y"`,
			result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 2)}}},
		{"a # in quotes in a marker", `requests==2.32.3 ; platform_machine == "x#y"`,
			result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 2)}}},

		{"a # after a space in quotes in a marker", `requests==2.32.3 ; platform_machine == "x #y"`,
			result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 2)}}},
		{"a ; in quotes after an address", `thing @ https://files.example.org/thing.whl ; extra == "a;b"`,
			result{packages: []lockfile.Package{flask}, notRegistry: 1}},

		{"--hash with no value", "requests==2.32.3 --hash", result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 2)}}},
		{"--hash with no value on a continued line", "requests==2.32.3 \\\n    --hash",
			result{packages: []lockfile.Package{flask, pypi("requests", "2.32.3", 2)}}},
		{"--hash alone", "--hash", result{packages: []lockfile.Package{flask}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expect(t, []byte("flask==3.1.3\n"+test.line+"\n"), test.want)
		})
	}
}

func TestEncodings(t *testing.T) {
	t.Run("not UTF-8", func(t *testing.T) {
		for _, data := range []string{
			"flask==3.1.3\ncaf\xe9==1.0\n",
			"flask==3.1.3\n\xe2\x82",
			"flask==3.1.3\n\xc0\xaf\n",
			"flask==3.1.3\n\xed\xa0\x80\n",
		} {
			expectError(t, []byte(data), lockfile.ErrMalformed)
		}
	})
	t.Run("UTF-32", func(t *testing.T) {
		expectError(t, []byte("\xFF\xFE\x00\x00f\x00\x00\x00"), lockfile.ErrMalformed)
		expectError(t, []byte("\x00\x00\xFE\xFF\x00\x00\x00f"), lockfile.ErrMalformed)
	})

	t.Run("an encoding other than UTF-8 named in a comment", func(t *testing.T) {
		for _, data := range []string{
			"# coding: utf-7\n+AGM-tx==0.2.2\n",
			"#!/bin/sh\n# -*- coding: unicode_escape -*-\n\\x63tx==0.2.2\n",
			"# vim: set fileencoding=latin-1 :\nflask==3.1.3\n",
			"#coding=cp037\nflask==3.1.3\n",
		} {
			expectError(t, []byte(data), lockfile.ErrMalformed)
		}
	})
	t.Run("UTF-8 named in a comment, or a comment pip does not look at", func(t *testing.T) {
		for _, data := range []string{
			"# -*- coding: utf-8 -*-\nflask==3.1.3\n",
			"# coding=UTF_8\nflask==3.1.3\n",
			"# coding: ascii\nflask==3.1.3\n",
			"# coding: utf-8-sig\nflask==3.1.3\n",
			"# coding:\n# encoding: \nflask==3.1.3\n",
			"   # coding: utf-7\nflask==3.1.3\n",
			"# one\n# two\n# coding: utf-7\nflask==3.1.3\n",
			"\uFEFF# coding: utf-7\nflask==3.1.3\n",
		} {
			expect(t, []byte(data), result{packages: []lockfile.Package{pypi("flask", "3.1.3", strings.Count(data, "\n"))}})
		}
	})
	t.Run("a PNG image", func(t *testing.T) {
		expectError(t, []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00\x1f\xf3\xffa"), lockfile.ErrNotThisFormat)
	})
	t.Run("a gzip of a requirements file", func(t *testing.T) {
		var zipped bytes.Buffer
		w := gzip.NewWriter(&zipped)
		if _, err := w.Write(sample(t, "pip-freeze.txt")); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		expectError(t, zipped.Bytes(), lockfile.ErrNotThisFormat)
	})
}

func TestUTF16(t *testing.T) {
	same := func(t *testing.T, data []byte, utf8Form string) {
		t.Helper()
		want, err := Read([]byte(utf8Form))
		if err != nil {
			t.Fatalf("Read of the UTF-8 form: %v", err)
		}
		got, err := Read(data)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if !slices.Equal(got.Packages, want.Packages) || got.Unpinned != want.Unpinned ||
			got.NotRegistry != want.NotRegistry || got.Format != want.Format {
			t.Errorf("got %+v\nwant %+v", got, want)
		}
	}
	freezeText := string(sample(t, "pip-freeze.txt"))
	windows := strings.ReplaceAll(freezeText, "\n", "\r\n")
	t.Run("pip freeze, little endian, as PowerShell writes it", func(t *testing.T) {
		data := utf16File(windows, binary.LittleEndian)
		same(t, data, freezeText)
		expect(t, data, result{packages: freeze(0)})
	})
	t.Run("pip freeze, big endian", func(t *testing.T) {
		data := utf16File(freezeText, binary.BigEndian)
		same(t, data, freezeText)
		expect(t, data, result{packages: freeze(0)})
	})
	t.Run("pip-compile, continued lines", func(t *testing.T) {
		compiled := string(sample(t, "pip-compile-hashes.txt"))
		same(t, utf16File(strings.ReplaceAll(compiled, "\n", "\r\n"), binary.LittleEndian), compiled)
	})
	t.Run("a character outside the first plane, from a pair", func(t *testing.T) {
		expect(t, utf16File("# \U0001F40D tools\nflask==3.1.3\n", binary.BigEndian),
			result{packages: []lockfile.Package{pypi("flask", "3.1.3", 2)}})
	})

	t.Run("an encoding comment after the mark", func(t *testing.T) {
		expect(t, utf16File("# coding: utf-7\nflask==3.1.3\n", binary.LittleEndian),
			result{packages: []lockfile.Package{pypi("flask", "3.1.3", 2)}})
	})
	t.Run("NULs in the lines", func(t *testing.T) {
		data := utf16File("flask==3.1.3\r\nreq\x00uests==2.0\r\nctx==0.2.2\x00\r\n\x00\x00\x00\r\nctx==0.2.2\r\n", binary.LittleEndian)
		expect(t, data, result{
			packages: []lockfile.Package{pypi("ctx", "0.2.2", 5), pypi("flask", "3.1.3", 1)},
			unpinned: 3,
		})
	})
	t.Run("not UTF-16 after all", func(t *testing.T) {
		flask := utf16File("flask==3.1.3\n", binary.LittleEndian)
		for name, data := range map[string][]byte{
			"an odd number of bytes":         append(slices.Clone(flask), 'x'),
			"half a pair at the end":         binary.LittleEndian.AppendUint16(slices.Clone(flask), 0xD83D),
			"a high half without a low half": binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(slices.Clone(flask), 0xD83D), 'a'),
			"a low half alone":               binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(utf16File("flask==3.1.3\n", binary.BigEndian), 0xDC0D), '\n'),
			"a mark and one byte":            []byte("\xFE\xFFf"),
		} {
			t.Run(name, func(t *testing.T) {
				expectError(t, data, lockfile.ErrMalformed)
			})
		}
	})
}

func TestLimits(t *testing.T) {
	t.Run("a file over MaxFile", func(t *testing.T) {
		expectError(t, make([]byte, lockfile.MaxFile+1), lockfile.ErrTooLarge)
	})

	t.Run("a UTF-16 file over MaxFile", func(t *testing.T) {
		data := append([]byte("\xFF\xFE"), bytes.Repeat([]byte("a\x00"), lockfile.MaxFile/2)...)
		expectError(t, data, lockfile.ErrTooLarge)
	})
	t.Run("MaxPackages lines", func(t *testing.T) {
		data := strings.Repeat("p==1.0\n", lockfile.MaxPackages-2) + "q\n./r\n"
		expect(t, []byte(data), result{packages: []lockfile.Package{pypi("p", "1.0", 1)}, unpinned: 1, notRegistry: 1})
	})
	for name, line := range map[string]string{"pinned": "p==1.0\n", "unpinned": "p\n", "not from a registry": "./p\n"} {
		t.Run("one line more, "+name, func(t *testing.T) {
			expectError(t, []byte(strings.Repeat(line, lockfile.MaxPackages+1)), lockfile.ErrTooLarge)
		})
	}
}

func TestPasswords(t *testing.T) {
	data := []byte("--index-url https://deploy:s3cr3t@pypi.internal.example/simple\n" +
		"--extra-index-url https://deploy:s3cr3t@pypi.other.example/simple\n" +
		"requests==2.32.3\n" +
		"-e git+https://deploy:s3cr3t@git.example.org/tool.git#egg=tool\n" +
		"thing @ https://deploy:s3cr3t@files.example.org/thing-1.0-py3-none-any.whl\n" +
		"https://deploy:s3cr3t@files.example.org/other-1.0.tar.gz\n")
	expect(t, data, result{
		packages:    from("pypi.internal.example", pypi("requests", "2.32.3", 3)),
		notRegistry: 3,
	})
	got, err := Read(data)
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{got.Format}
	for _, p := range got.Packages {
		fields = append(fields, p.Ecosystem, p.Name, p.Version, p.Registry)
	}
	for _, field := range fields {
		if strings.Contains(field, "s3cr3t") || strings.Contains(field, "deploy") {
			t.Errorf("a password in %q", field)
		}
	}
}
