package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		exit       int
		stdoutHas  string
		stderrHas  string
		stdoutNone bool
	}{
		{name: "no command is not a check, and says how to use it", args: nil, exit: exitNotChecked, stderrHas: "Usage: blackmere", stdoutNone: true},
		{name: "version", args: []string{"version"}, exit: exitClear, stdoutHas: "blackmere " + version},
		{name: "help is asked for, so it goes where answers go", args: []string{"help"}, exit: exitClear, stdoutHas: "Usage: blackmere"},
		{name: "a command that does not exist is never taken for a clean check", args: []string{"skimm"}, exit: exitNotChecked, stderrHas: `there is no command "skimm"`, stdoutNone: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(c.args, &stdout, &stderr); got != c.exit {
				t.Errorf("exit %d, want %d", got, c.exit)
			}
			if c.stdoutHas != "" && !strings.Contains(stdout.String(), c.stdoutHas) {
				t.Errorf("stdout %q does not have %q", stdout.String(), c.stdoutHas)
			}
			if c.stderrHas != "" && !strings.Contains(stderr.String(), c.stderrHas) {
				t.Errorf("stderr %q does not have %q", stderr.String(), c.stderrHas)
			}
			if c.stdoutNone && stdout.Len() != 0 {
				t.Errorf("stdout should be empty, has %q", stdout.String())
			}
		})
	}
}

func TestShort(t *testing.T) {
	for in, want := range map[string]string{
		"unknown": "unknown",
		"0123456789abcdef0123456789abcdef01234567":         "0123456789ab",
		"0123456789abcdef0123456789abcdef01234567-changed": "0123456789ab-changed",
	} {
		if got := short(in); got != want {
			t.Errorf("short(%q) = %q, want %q", in, got, want)
		}
	}
}
