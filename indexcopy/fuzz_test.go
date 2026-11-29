package indexcopy

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func FuzzOpen(f *testing.F) {
	public, private := testKey("fuzz")
	var good bytes.Buffer
	if err := Write(&good, testHead, sampleEntries(), private); err != nil {
		f.Fatal(err)
	}
	f.Add(good.Bytes())
	f.Add(good.Bytes()[:headerLen])
	f.Add([]byte(magic))
	f.Add([]byte{})

	trusted := []ed25519.PublicKey{public}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Open(data, trusted)
		if bytes.Equal(data, good.Bytes()) {
			if err != nil {
				t.Fatalf("the one good copy was refused: %v", err)
			}
			return
		}
		if err == nil {
			t.Fatalf("a copy nobody signed was read: %d entries", c.Len())
		}
		if !errors.Is(err, ErrSignature) {
			t.Fatalf("bytes nobody signed got past the signature: %v", err)
		}
	})
}

func FuzzParse(f *testing.F) {
	head := "blackmere index copy\t1\nmade\t2026-11-26T21:30:00Z\nseq\t7\n"
	f.Add(head + "entries\t2\n\nnpm\ta\t*\tMAL-1\t\t\nnpm\tb\t1.0.0>1.0.1,1.0.2\tGHSA-1,MAL-2\t2026-01-02\tA note.\n")
	f.Add(head + "entries\t1\n\npypi\tflask-login\t1,2a1,3.post1\tPYSEC-1\n")
	f.Add(head + "entries\t0\n\n")

	f.Add(head + "entries\t1\n\nnpm\tnode-ipc\t10.1.1..10.1.3,12.0.1\tGHSA-1,MAL-2\t2022-03-16\t\t2\t2022-03-16 GHSA-1 10.1.1..10.1.3 A title\t- MAL-2 12.0.1 \tlater\n")
	f.Add("")
	f.Add("blackmere index copy\t2\n")

	f.Add(head + "entries\t777770000")

	f.Add("blackmere index copy\t1\nmade\t0001-01-01T0:00:00Z\nseq\t1\nentries\t2\n\nnpm\t0\t0\t0\nnpm\t00000000000000\t0\t0")

	_, private := testKey("fuzz")
	f.Fuzz(func(t *testing.T, body string) {
		c, err := parse([]byte(body))
		if err != nil {
			return
		}

		entries := make([]Entry, 0, c.Len())
		for _, e := range c.entries {
			entries = append(entries, *e)
		}
		var out bytes.Buffer
		if err := Write(&out, c.Head, entries, private); err != nil {
			t.Fatalf("the reader accepted what the writer refuses: %v", err)
		}
		again, err := Open(out.Bytes(), []ed25519.PublicKey{private.Public().(ed25519.PublicKey)})
		if err != nil || again.Len() != c.Len() || again.Seq != c.Seq || !again.Made.Equal(c.Made) {
			t.Fatalf("written and read back: %v", err)
		}
	})
}

func FuzzCanonName(f *testing.F) {
	for _, s := range []string{"Flask_Login", "a--b", "-a", "a-", "", "\x00", "@Scope/Name", strings.Repeat("._-", 100)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, ecosystem := range []string{NPM, PyPI} {
			name := CanonName(ecosystem, s)
			if again := CanonName(ecosystem, name); again != name {
				t.Fatalf("CanonName(%s, %q) = %q, and again %q", ecosystem, s, name, again)
			}
			if len(name) > len(s) {
				t.Fatalf("folding %q grew it to %q", s, name)
			}
		}
	})
}
