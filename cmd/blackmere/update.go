package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"blackmere.dev/skim/releasekeys"
	"blackmere.dev/skim/update"
)

var testReleaseKey string

const (
	updateDone   = 0
	updateFailed = 1
	updateAsked  = 2
)

const updateUsage = `Usage: blackmere update [--check]

Updates blackmere to the newest release, checked against the release key and the checksums
as the installer checks them, and replaces this program with it in one step.

  --check   Only say whether there is a newer release. Change nothing.
  --help    Print this.

blackmere also does this by itself, at most once a day, after "blackmere skim" has given its
result: never in CI, never with --index, --hook or --json, and never when BLACKMERE_NO_UPDATE
is set. Where this user cannot replace the program (it was installed by root, say), it says
how to update it instead.
`

const (
	checkEvery    = 24 * time.Hour
	checkTimeout  = 15 * time.Second
	updateTimeout = 2 * time.Minute
	checkedFile   = "update-checked"
)

var ciVariables = []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI", "JENKINS_URL", "TF_BUILD"}

func releaseKeys() ([]*ecdsa.PublicKey, error) {
	if testReleaseKey != "" {
		return releasekeys.Trusted(testReleaseKey)
	}
	return releasekeys.Trusted()
}

func releaseSource() (update.Source, error) {
	keys, err := releaseKeys()
	if err != nil {
		return update.Source{}, err
	}
	base := os.Getenv("BLACKMERE_RELEASE_URL")
	if base == "" {
		base = update.DefaultBase
	}
	return update.Source{Base: base, Agent: "blackmere/" + version, Keys: keys}, nil
}

func thisProgram() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("finding this program's own file: %w", err)
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("finding this program's own file: %w", err)
	}
	return real, nil
}

var program = thisProgram

func cannotReplace(latest, exe string) string {
	return fmt.Sprintf("blackmere %s is out, and this user cannot replace %s: run \"sudo blackmere update\", or the installer again as the user who installed it.\n", latest, exe)
}

func runUpdate(args []string, out, errOut *output) int {
	check := false
	for _, arg := range args {
		switch arg {
		case "--check":
			check = true
		case "--help", "-h":
			out.printf("%s", updateUsage)
			return updateDone
		default:
			errOut.printf("blackmere update: there is no option %q\n\n%s", arg, updateUsage)
			return updateAsked
		}
	}
	if !update.IsRelease(version) {
		errOut.printf("blackmere update: this is a build from the source (%s), not a release: it does not update itself.\n", version)
		return updateFailed
	}
	source, err := releaseSource()
	if err != nil {
		errOut.printf("blackmere update: %v\n", err)
		return updateFailed
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	latest, err := source.Latest(ctx)
	if err != nil {
		errOut.printf("blackmere update: %v\n", err)
		return updateFailed
	}
	if !update.Newer(version, latest) {
		out.printf("blackmere is up to date (%s).\n", version)
		return updateDone
	}
	if check {
		out.printf("blackmere %s is out; this is %s. \"blackmere update\" updates it.\n", latest, version)
		return updateDone
	}
	exe, err := program()
	if err == nil && !writable(filepath.Dir(exe)) {
		errOut.printf("blackmere update: %s", cannotReplace(latest, exe))
		return updateFailed
	}
	if err == nil {
		err = source.Apply(ctx, version, latest, runtime.GOOS, runtime.GOARCH, exe)
	}
	if err != nil {
		errOut.printf("blackmere update: %v\n", err)
		return updateFailed
	}
	out.printf("Updated blackmere from %s to %s.\n", version, latest)
	return updateDone
}

type autoEnv struct {
	getenv  func(string) string
	exe     func() (string, error)
	source  func() (update.Source, error)
	now     time.Time
	dir     string
	version string
	goos    string
	goarch  string
}

func defaultAutoEnv() autoEnv {
	return autoEnv{
		getenv: os.Getenv, exe: thisProgram, source: releaseSource, now: time.Now(), dir: keptIn(),
		version: version, goos: runtime.GOOS, goarch: runtime.GOARCH,
	}
}

func autoUpdate(opts skimOptions, stderr io.Writer, env autoEnv) {
	if opts.indexFile != "" || opts.hook || opts.json || !update.IsRelease(env.version) || env.getenv("BLACKMERE_NO_UPDATE") != "" {
		return
	}
	for _, name := range ciVariables {
		if env.getenv(name) != "" {
			return
		}
	}
	if env.dir == "" || !dueForCheck(env.dir, env.now) {
		return
	}
	exe, err := env.exe()
	if err != nil {
		return
	}

	canReplace := writable(filepath.Dir(exe))
	if canReplace && env.goos == "windows" {
		if err := os.Remove(update.OldFile(exe)); err != nil && !os.IsNotExist(err) {
			say(stderr, fmt.Sprintf("blackmere: the program an update replaced could not be removed: %v\n", err))
		}
	}

	if err := markChecked(env.dir, env.now); err != nil {
		return
	}
	source, err := env.source()
	if err != nil {
		say(stderr, fmt.Sprintf("blackmere: could not check for a newer version: %v\n", err))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	latest, err := source.Latest(ctx)
	cancel()
	if err != nil {
		say(stderr, fmt.Sprintf("blackmere: could not check for a newer version: %v\n", err))
		return
	}
	if !update.Newer(env.version, latest) {
		return
	}
	if !canReplace {
		say(stderr, "blackmere: "+cannotReplace(latest, exe))
		return
	}
	ctx, cancel = context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	if err := source.Apply(ctx, env.version, latest, env.goos, env.goarch, exe); err != nil {
		say(stderr, fmt.Sprintf("blackmere: could not update to %s: %v\n", latest, err))
		return
	}
	say(stderr, fmt.Sprintf("blackmere: updated from %s to %s; the next run uses it.\n", env.version, latest))
}

func say(w io.Writer, text string) {
	if _, err := io.WriteString(w, text); err != nil {
		return
	}
}

func dueForCheck(dir string, now time.Time) bool {
	data, err := os.ReadFile(filepath.Join(dir, checkedFile))
	if err != nil || len(data) > 64 {
		return true
	}
	last, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return true
	}
	age := now.Sub(last)

	return age >= checkEvery || age < 0
}

func markChecked(dir string, now time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dir, checkedFile+".*")
	if err != nil {
		return err
	}
	_, writeErr := temporary.WriteString(now.UTC().Format(time.RFC3339) + "\n")
	if err := errors.Join(writeErr, temporary.Close()); err != nil {
		return errors.Join(err, os.Remove(temporary.Name()))
	}
	return os.Rename(temporary.Name(), filepath.Join(dir, checkedFile))
}

func writable(dir string) bool {
	probe, err := os.CreateTemp(dir, ".blackmere-writable-*")
	if err != nil {
		return false
	}
	closeErr := probe.Close()
	removeErr := os.Remove(probe.Name())
	return closeErr == nil && removeErr == nil
}
