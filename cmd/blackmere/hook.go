package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"blackmere.dev/skim/find"
)

const hookScript = `#!/bin/sh
# Put here by "blackmere skim --install-hook". It stops a commit while a lockfile in this
# repository pins a known compromise, or cannot be checked. Delete this file to take it away.
exec blackmere skim --hook
`

const hookLine = "blackmere skim --hook"

func installHook(out, errOut *output) int {
	refuse := func(why string) int {
		errOut.printf("blackmere skim: %s\nTo add the check by hand, put this line in the repository's pre-commit hook:\n  %s\n", why, hookLine)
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
	existing, err := find.ReadFile(path, 1<<20)
	switch {
	case err == nil && string(existing) == hookScript:
		out.printf("The hook is already in %s.\n", filepath.ToSlash(path))
		return exitClear
	case err == nil || !errors.Is(err, fs.ErrNotExist):
		return refuse("there is already a pre-commit hook in this repository, and Skim does not change it.")
	}
	if err := writeNew(path, hookScript); err != nil {
		return refuse(find.Printable(err.Error()) + ".")
	}
	out.printf("The hook is in %s. A commit is now stopped while a lockfile here pins a known compromise.\n", filepath.ToSlash(path))
	out.printf("If this repository keeps its hooks somewhere else (core.hooksPath, husky), add the line \"%s\" there instead.\n", hookLine)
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
