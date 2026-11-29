package main

import (
	"fmt"
	"io"
	"os"

	"blackmere.dev/skim/skim"
)

var (
	version = "0.0.0-dev"
	commit  = "unknown"
)

const (
	exitClear      = skim.ExitClear
	exitFinding    = skim.ExitFinding
	exitNotChecked = skim.ExitNotChecked
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type output struct {
	w   io.Writer
	err error
}

func (o *output) Write(p []byte) (int, error) {
	if o.err != nil {
		return 0, o.err
	}
	n, err := o.w.Write(p)
	if err != nil {
		o.err = err
	}
	return n, err
}

func (o *output) printf(format string, a ...any) {
	if _, err := fmt.Fprintf(o, format, a...); err != nil && o.err == nil {
		o.err = err
	}
}

func run(args []string, stdout, stderr io.Writer) int {
	out, errOut := &output{w: stdout}, &output{w: stderr}
	code := dispatch(args, out, errOut)

	if code == exitClear && (out.err != nil || errOut.err != nil) {
		return exitNotChecked
	}
	return code
}

func dispatch(args []string, out, errOut *output) int {
	if len(args) == 0 {
		errOut.printf("%s", usage)
		return exitNotChecked
	}
	switch args[0] {
	case "skim":
		return runSkim(args[1:], out, errOut)
	case "update":
		return runUpdate(args[1:], out, errOut)
	case "version", "--version", "-V":
		out.printf("blackmere %s (%s)\n", version, short(commit))
		if testIndexKey != "" {
			out.printf("Built for tests: it trusts a test key on a copy of the Index. Not a release.\n")
		}
		if testReleaseKey != "" {
			out.printf("Built for tests: it trusts a test release key for its updates. Not a release.\n")
		}
		return exitClear
	case "help", "--help", "-h":
		out.printf("%s", usage)
		return exitClear
	default:
		errOut.printf("blackmere: there is no command %q\n\n%s", args[0], usage)
		return exitNotChecked
	}
}

const usage = `Usage: blackmere <command>

Commands:
  skim      Check this project's lockfiles against the Index of known compromises.
            "blackmere skim --help" says more.
  update    Update blackmere to the newest release ("--check" only says whether there is one).
  version   Print the version and the commit it was built from.
  help      Print this.
`

func short(c string) string {
	const mark = "-changed"
	changed := len(c) > len(mark) && c[len(c)-len(mark):] == mark
	if changed {
		c = c[:len(c)-len(mark)]
	}
	if len(c) > 12 {
		c = c[:12]
	}
	if changed {
		c += mark
	}
	return c
}
