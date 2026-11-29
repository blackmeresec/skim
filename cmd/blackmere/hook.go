package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"blackmere.dev/skim/check"
	"blackmere.dev/skim/find"
)

func hookLine(failOn check.Level) string {
	if failOn == check.Suspicious {
		return "blackmere skim --hook --fail-on suspicious"
	}
	return "blackmere skim --hook"
}

func stops(failOn check.Level) string {
	if failOn == check.Suspicious {
		return "a known compromise or a release under review"
	}
	return "a known compromise"
}

func hookScript(failOn check.Level) string {
	return "#!/bin/sh\n" +
		"# Put here by \"blackmere skim --install-hook\". It stops a commit while a lockfile in this\n" +
		"# repository pins " + stops(failOn) + ", or cannot be checked. Delete this file to take it away.\n" +
		"exec " + hookLine(failOn) + "\n"
}

func installHook(failOn check.Level, out, errOut *output) int {
	refuse := func(why string) int {
		errOut.printf("blackmere skim: %s\nTo add the check by hand, put this line in the repository's pre-commit hook:\n  %s\n", why, hookLine(failOn))
		return exitNotChecked
	}
	hooks := filepath.Join(".git", "hooks")
	for _, folder := range []string{".git", hooks} {
		info, err := os.Lstat(folder)
		switch {
		case errors.Is(err, fs.ErrNotExist) && folder == ".git":
			return refuse("this folder is not the top of a git repository: there is no .git in it.")
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(folder, 0o755); err != nil {
				return refuse(find.Printable(err.Error()) + ".")
			}
		case err != nil:
			return refuse(find.Printable(err.Error()) + ".")
		case !info.IsDir():

			return refuse(folder + " is not a folder here (a worktree, a submodule, or hooks kept somewhere else), and Skim writes nowhere else.")
		}
	}

	path := filepath.Join(hooks, "pre-commit")
	script := hookScript(failOn)
	existing, err := find.ReadFile(path, 1<<20)
	switch {
	case err == nil && string(existing) == script:
		out.printf("The hook is already in %s.\n", filepath.ToSlash(path))
		return exitClear
	case err == nil || !errors.Is(err, fs.ErrNotExist):
		return refuse("there is already a pre-commit hook in this repository, and Skim does not change it.")
	}
	if err := writeNew(path, script); err != nil {
		return refuse(find.Printable(err.Error()) + ".")
	}
	out.printf("The hook is in %s. A commit is now stopped while a lockfile here pins %s.\n", filepath.ToSlash(path), stops(failOn))
	out.printf("If this repository keeps its hooks somewhere else (core.hooksPath, husky), add the line \"%s\" there instead.\n", hookLine(failOn))
	return exitClear
}

func writeNew(path, content string) (err error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	_, err = file.WriteString(content)
	return err
}
