package version

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

type vector struct {
	line int
	a, b string

	valid bool
	order int

	canonA, canonB string
}

func TestAgainstReference(t *testing.T) {
	for _, file := range []struct {
		ecosystem, path, header string
	}{
		{NPM, "testdata/semver.tsv", "a\tb\tresult"},
		{PyPI, "testdata/pep440.tsv", "a\tb\tresult\tcanon_a\tcanon_b"},
	} {
		t.Run(file.ecosystem, func(t *testing.T) {
			vectors, err := readVectors(file.path, file.header)
			if err != nil {
				t.Fatal(err)
			}

			if len(vectors) < 2000 {
				t.Fatalf("%s: only %d pairs", file.path, len(vectors))
			}
			wrong := 0
			for _, v := range vectors {
				if problems := disagreements(file.ecosystem, v); len(problems) > 0 {
					wrong++
					t.Errorf("%s:%d: %q against %q: %s", file.path, v.line, v.a, v.b, strings.Join(problems, "; "))
				}
			}
			if wrong > 0 {
				t.Errorf("%s: %d of %d pairs disagree with the reference", file.path, wrong, len(vectors))
			}
		})
	}
}

func disagreements(ecosystem string, v vector) []string {
	var problems []string
	got, ok := Compare(ecosystem, v.a, v.b)
	switch {
	case !v.valid && ok:
		problems = append(problems, fmt.Sprintf("Compare = %d, true; the reference reads one of them as no version", got))
	case v.valid && !ok:
		problems = append(problems, fmt.Sprintf("Compare = %d, false; the reference orders them %d", got, v.order))
	case v.valid && sign(got) != v.order:
		problems = append(problems, fmt.Sprintf("Compare = %d; the reference orders them %d", got, v.order))
	}
	if ecosystem != PyPI {
		return problems
	}
	for _, side := range [][2]string{{v.a, v.canonA}, {v.b, v.canonB}} {
		s, canon := side[0], side[1]

		if _, ok := Compare(PyPI, s, s); ok != (canon != "") {
			problems = append(problems, fmt.Sprintf("Compare reads %q as a version: %v; the reference: %v", s, ok, canon != ""))
		}
		if folded := Canon(PyPI, s); canon != "" && folded != canon {
			problems = append(problems, fmt.Sprintf("Canon(%q) = %q; the reference writes %q", s, folded, canon))
		}
	}

	if v.valid && ok && (got == 0) != (v.canonA == v.canonB) {
		problems = append(problems, fmt.Sprintf("Compare = %d, and the reference writes them %q and %q", got, v.canonA, v.canonB))
	}
	return problems
}

func readVectors(path, header string) ([]vector, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading the reference: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if lines[0] != header {
		return nil, fmt.Errorf("%s: header %q, want %q", path, lines[0], header)
	}
	columns := strings.Count(header, "\t") + 1
	vectors := make([]vector, 0, len(lines)-1)
	for i, line := range lines[1:] {
		v, err := parseVector(line, columns)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+2, err)
		}
		v.line = i + 2
		vectors = append(vectors, v)
	}
	return vectors, nil
}

func parseVector(line string, columns int) (vector, error) {
	raw := strings.Split(line, "\t")
	if len(raw) != columns {
		return vector{}, fmt.Errorf("%d fields, want %d", len(raw), columns)
	}
	fields := make([]string, columns)
	for i, field := range raw {
		s, err := strconv.Unquote(`"` + field + `"`)
		if err != nil {
			return vector{}, fmt.Errorf("field %d, %q: %w", i+1, field, err)
		}
		fields[i] = s
	}
	v := vector{a: fields[0], b: fields[1]}
	switch fields[2] {
	case "invalid":
	case "-1":
		v.valid, v.order = true, -1
	case "0":
		v.valid = true
	case "1":
		v.valid, v.order = true, 1
	default:
		return vector{}, fmt.Errorf("result %q is none of -1, 0, 1 and invalid", fields[2])
	}
	if columns == 5 {
		v.canonA, v.canonB = fields[3], fields[4]

		if v.valid != (v.canonA != "" && v.canonB != "") {
			return vector{}, fmt.Errorf("result %q with canonical forms %q and %q", fields[2], v.canonA, v.canonB)
		}
	}
	return v, nil
}
