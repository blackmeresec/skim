package requirements

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"blackmere.dev/skim/lockfile"
)

func FuzzRead(f *testing.F) {
	paths, err := filepath.Glob(filepath.Join("testdata", "*.txt"))
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		for _, piece := range pieces(data, 256) {
			f.Add(piece)
		}
	}
	for _, seed := range []string{
		"",
		"\uFEFFflask==3.1.3 \\\r\n    --hash=sha256:00\r\n",
		"a\\\n==1\\",
		"requests===2.0\\\n\x1b[31m\n",
		"requests[socks] (==2.0, ) ; python_version < '3' # note\n",
		"-e .\n--ind 'https://u:p@h.example/s'\nx @ https://h.example/x.whl\n",
		"--no-index\n-ihttps://h.example\n--extra \"https://pypi.org\"\nctx==0.2.2\rmistralai===2.4.6\u2028",
		"# -*- coding: utf-8 -*-\n#coding=utf-7\n",
		"ctx==0.2.2,>=0,==0.2.2.0\nctx==1.0rc1,==1.0-RC.1\nctx==1.0+a,==1.0\n",
		"\xff\xfe",
	} {
		f.Add([]byte(seed))
	}
	f.Add(utf16File("flask==3.1.3 \\\r\n    --hash=sha256:00\r\nreq\x00uests==2.0\r\n# \U0001F40D\r\n", binary.LittleEndian))
	f.Add(utf16File("-e .\nctx==0.2.2,>=0\n--index-url https://h.example/s\n", binary.BigEndian))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<10 {
			return
		}
		got, err := Read(data)
		if err != nil {
			return
		}
		if n := len(got.Packages) + got.Unpinned + got.NotRegistry; n > lockfile.MaxPackages {
			t.Fatalf("%d packages, over the limit", n)
		}
		for _, p := range got.Packages {
			if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Fatalf("a field that is not plain: %q %q", p.Name, p.Version)
			}
			if p.Registry != "" && !lockfile.PlainField(p.Registry) {
				t.Fatalf("a registry that is not plain: %q", p.Registry)
			}
		}
	})
}

func pieces(data []byte, size int) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		end := 0
		for end < len(data) {
			next := len(data)
			if newline := bytes.IndexByte(data[end:], '\n'); newline >= 0 {
				next = end + newline + 1
			}
			if end > 0 && next > size {
				break
			}
			end = next
		}
		out = append(out, data[:end])
		data = data[end:]
	}
	return out
}
