package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"blackmere.dev/skim/find"
	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/indexsource"
	"blackmere.dev/skim/machine"
	"blackmere.dev/skim/setaside"
	"blackmere.dev/skim/skim"
)

const skimUsage = `Usage: blackmere skim [options] [path ...]

Checks every lockfile under the folder it is run in (or under each path given, or the
lockfile a path names) against the Index of known compromises. It reads package-lock.json,
npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock and requirements.txt. The check is made on
this machine. Nothing about the project is sent anywhere: Skim asks for the Index's public
copy, and at most once a day which version of itself is the newest.

After a run it updates itself to the newest release, at most once a day, checked against the
release key as the installer checks it: never in CI, never with --index, --hook or --json, and
never when BLACKMERE_NO_UPDATE is set.

With --deep it reads beyond the lockfiles as well, for what no lockfile names: what is
installed (node_modules, Python environments) in each folder and in this machine's shared
places (global npm, npx, the system's and the user's Python, pyenv, conda, pipx, uv tools);
packages the source names itself (npm: and CDN imports, PEP 723 script blocks, install
commands in scripts, Dockerfiles and CI files); and the package managers' caches on this
machine (npm, yarn, pnpm, bun, Deno, pip, uv), which hold what was downloaded here even after
every project moved off it. It all stays on this machine, as every run does.

It ends with:
  0  everything was checked and nothing known was found
  1  a known compromise was found
  2  something could not be checked (never to be read as "clear")

Options:
  --json             Print the result as JSON.
  --index FILE       Check against this copy of the Index, and make no request at all.
  --index-url URL    Fetch the copy from here. Also read from BLACKMERE_INDEX_URL.
  --max-age AGE      End with 2 if the copy is older than this: "36h", or "3d" for days.
  --set-aside FILE   Read findings set aside from here. Without it, skim-set-aside.txt
                     in this folder is read if it is there.
  --no-set-aside     Set nothing aside, whatever file is there.
  --hook             Print as a commit hook does: only what stops the commit.
  --install-hook     Put a pre-commit hook in this repository that runs "blackmere skim --hook".
  --deep             Read what is installed, what the source names, and this machine's caches.
  --help             Print this.
`

const staleAfter = 72 * time.Hour

type skimOptions struct {
	json, hook, installHook, noAside, help, deep bool
	indexFile, indexURL, asideFile               string
	maxAge                                       time.Duration
	paths                                        []string
}

func parseSkim(args []string) (skimOptions, error) {
	var o skimOptions
	onlyPaths := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if onlyPaths || !strings.HasPrefix(arg, "-") {
			o.paths = append(o.paths, arg)
			continue
		}
		if arg == "--" {
			onlyPaths = true
			continue
		}
		name, value, hasValue := strings.Cut(arg, "=")

		take := func() (string, error) {
			if hasValue {
				if value == "" {
					return "", fmt.Errorf("%s needs a value", name)
				}
				return value, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", name)
			}
			i++
			return args[i], nil
		}
		var err error
		switch name {
		case "--json":
			o.json = true
		case "--hook":
			o.hook = true
		case "--install-hook":
			o.installHook = true
		case "--deep":
			o.deep = true
		case "--no-set-aside":
			o.noAside = true
		case "--help", "-h":
			o.help = true
		case "--index":
			o.indexFile, err = take()
		case "--index-url":
			o.indexURL, err = take()
		case "--set-aside":
			o.asideFile, err = take()
		case "--max-age":
			var age string
			if age, err = take(); err == nil {
				o.maxAge, err = parseAge(age)
			}
		default:
			return o, fmt.Errorf("there is no option %s", find.Printable(name))
		}
		if err != nil {
			return o, err
		}
		switch name {
		case "--json", "--hook", "--install-hook", "--no-set-aside", "--help", "-h", "--deep":
			if hasValue {
				return o, fmt.Errorf("%s takes no value", name)
			}
		}
	}
	switch {
	case o.json && o.hook:
		return o, errors.New("--json and --hook are two ways to print, and one run prints one way")
	case o.deep && (o.hook || o.installHook):
		return o, errors.New("--deep reads the whole machine, and a commit hook must not wait on that: run blackmere skim --deep by itself")
	case o.noAside && o.asideFile != "":
		return o, errors.New("--set-aside and --no-set-aside cannot both be meant")
	case o.indexFile != "" && o.indexURL != "":
		return o, errors.New("--index and --index-url cannot both be meant")
	}
	return o, nil
}

func parseAge(s string) (time.Duration, error) {
	bad := fmt.Errorf("--max-age is hours or days, written like 36h or 3d: %q is neither", find.Printable(s))
	if len(s) < 2 || len(s) > 6 {
		return 0, bad
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || n <= 0 {
		return 0, bad
	}
	switch s[len(s)-1] {
	case 'h':
		return time.Duration(n) * time.Hour, nil
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return 0, bad
}

func runSkim(args []string, out, errOut *output) int {
	opts, err := parseSkim(args)
	if err != nil {
		errOut.printf("blackmere skim: %v\n\n%s", err, skimUsage)
		return exitNotChecked
	}
	if opts.help {
		out.printf("%s", skimUsage)
		return exitClear
	}
	if opts.installHook {
		return installHook(out, errOut)
	}

	now := time.Now()
	c, note, err := indexFor(opts)
	if err == nil && opts.maxAge > 0 && now.Sub(c.Made) > opts.maxAge {
		err = fmt.Errorf("the copy of the Index was made on %s, which is older than --max-age allows", day(c.Made))
	}
	if err != nil {
		code := finish(opts, skim.Report{NotChecked: []string{sentence(err)}}, nil, out, errOut)
		autoUpdate(opts, errOut.w, defaultAutoEnv())
		return code
	}
	if note != "" {
		errOut.printf("blackmere skim: %s Checking against the copy made on %s.\n", note, day(c.Made))
	} else if now.Sub(c.Made) > staleAfter {
		errOut.printf("blackmere skim: the copy of the Index was made on %s. Compromises recorded since are not in it.\n", day(c.Made))
	}

	aside, asideProblem := setAside(opts, now)
	report := skim.Run(skim.Options{Paths: opts.paths, Copy: c, Aside: aside, Today: now, Deep: opts.deep, Machine: machine.Current(runtime.GOOS)})
	if asideProblem != "" {
		report.NotChecked = append(report.NotChecked, asideProblem)
	}
	code := finish(opts, report, c, out, errOut)

	autoUpdate(opts, errOut.w, defaultAutoEnv())
	return code
}

func finish(opts skimOptions, report skim.Report, c *indexcopy.Copy, out, errOut *output) int {
	var err error
	switch {
	case opts.hook:
		err = skim.Hook(out, report)
	case opts.json && c == nil:
		err = skim.JSONFailure(out, strings.Join(report.NotChecked, " "))
	case opts.json:
		err = skim.JSON(out, report, c)
	default:
		err = skim.Text(out, report)
		for _, entry := range report.Unused {
			errOut.printf("blackmere skim: %s is set aside, and no lockfile here pins it: the entry can go.\n", entry.Shown())
		}
	}
	code := report.ExitCode()
	if err != nil && code == exitClear {
		return exitNotChecked
	}
	return code
}

func indexFor(opts skimOptions) (c *indexcopy.Copy, note string, err error) {
	keys, err := trustedKeys()
	if err != nil {
		return nil, "", err
	}
	if opts.indexFile != "" {
		c, err = indexsource.FromFile(opts.indexFile, keys)
		if err != nil {
			return nil, "", fmt.Errorf("the copy of the Index in %s could not be used: %w", find.Printable(opts.indexFile), err)
		}
		return c, "", nil
	}
	address := opts.indexURL
	if address == "" {
		address = os.Getenv("BLACKMERE_INDEX_URL")
	}
	if address == "" {
		address = indexsource.DefaultURL
	}
	source := indexsource.Source{URL: address, Dir: keptIn(), Keys: keys, Agent: "blackmere/" + version}
	got, err := source.Get(context.Background())
	if err != nil {
		return nil, "", err
	}
	return got.Copy, got.Problem, nil
}

func keptIn() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "blackmere")
}

func setAside(opts skimOptions, now time.Time) (list *setaside.List, problem string) {
	if opts.noAside {
		return nil, ""
	}
	path, named := opts.asideFile, opts.asideFile != ""
	if !named {
		path = setaside.FileName
	}
	shown := find.Printable(filepath.ToSlash(path))
	data, err := find.ReadFile(path, setaside.MaxFile)
	switch {
	case err == nil:
	case !named && errors.Is(err, fs.ErrNotExist):
		return nil, ""
	default:
		return nil, fmt.Sprintf("%s sets nothing aside: %v", shown, err)
	}
	list, err = setaside.Parse(data, now)
	if err != nil {
		return nil, fmt.Sprintf("%s sets nothing aside: %v", shown, err)
	}
	return list, ""
}

func sentence(err error) string {
	s := find.Printable(err.Error())
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func day(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}
