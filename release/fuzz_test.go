package release

import (
	"strings"
	"testing"
)

func FuzzParseSums(f *testing.F) {
	f.Add(sumOf("a") + "  blackmere-linux-amd64\n" + sumOf("b") + "  install.sh\n")
	f.Add(sumOf("a") + "  ../x\n")
	f.Add(sumOf("a") + "  /etc/passwd\n")
	f.Add(sumOf("a") + " *x\n")
	f.Add("")
	f.Add("\n")
	f.Fuzz(func(t *testing.T, text string) {
		sums, err := ParseSums([]byte(text))
		if err != nil {
			return
		}
		lines := make([]string, 0, len(sums))
		for _, s := range sums {
			if !plainName(s.Name) || strings.ContainsAny(s.Name, `/\`) || s.Name == SumsFile || s.Name == SigFile {
				t.Fatalf("accepted the name %q", s.Name)
			}
			lines = append(lines, s.SHA256+"  "+s.Name+"\n")
		}
		if strings.Join(lines, "") != text {
			t.Fatalf("read %q as %+v", text, sums)
		}
	})
}
