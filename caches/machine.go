package caches

import (
	"os"
	"path/filepath"

	"blackmere.dev/skim/find"
	"blackmere.dev/skim/machine"
)

func OnMachine(e machine.Env) []Cache {
	l := lister{env: e}
	windows, darwin := e.GOOS == "windows", e.GOOS == "darwin"
	localAppData := machine.First(e.Var("LOCALAPPDATA"), e.InHome("AppData", "Local"))
	xdgCache := machine.First(e.Var("XDG_CACHE_HOME"), e.InHome(".cache"))

	npm := machine.First(e.Var("npm_config_cache"), e.InHome(".npm"))
	if windows {
		npm = machine.First(e.Var("npm_config_cache"), localAppData.Join("npm-cache"))
	}
	l.add(npmCache, npm)

	switch {
	case windows:
		l.add(yarnClassic, machine.First(e.Var("YARN_CACHE_FOLDER"), localAppData.Join("Yarn", "Cache")))
	case darwin:
		l.add(yarnClassic, machine.First(e.Var("YARN_CACHE_FOLDER"), e.InHome("Library", "Caches", "Yarn")))
	default:
		l.add(yarnClassic, machine.First(e.Var("YARN_CACHE_FOLDER"), xdgCache.Join("yarn")))
		l.add(yarnClassic, e.System("usr", "local", "share", ".cache", "yarn"))
	}

	berry := machine.First(e.Var("YARN_GLOBAL_FOLDER"), e.Var("XDG_DATA_HOME", "yarn", "berry"), e.InHome(".yarn", "berry"))
	if windows {
		berry = machine.First(e.Var("YARN_GLOBAL_FOLDER"), localAppData.Join("Yarn", "Berry"))
	}
	l.add(yarnBerry, berry.Join("cache"))

	pnpmHome := machine.First(e.Var("PNPM_HOME"), e.Var("XDG_DATA_HOME", "pnpm"), e.InHome(".local", "share", "pnpm"))
	switch {
	case windows:
		pnpmHome = machine.First(e.Var("PNPM_HOME"), localAppData.Join("pnpm"))
	case darwin:
		pnpmHome = machine.First(e.Var("PNPM_HOME"), e.InHome("Library", "pnpm"))
	}
	l.add(pnpmStore, pnpmHome.Join("store"))
	l.add(pnpmStore, e.System(".pnpm-store"))

	l.add(bunCache, machine.First(e.Var("BUN_INSTALL_CACHE_DIR"), e.Var("BUN_INSTALL", "install", "cache"), e.InHome(".bun", "install", "cache")))

	switch {
	case windows:
		l.add(denoCache, machine.First(e.Var("DENO_DIR"), localAppData.Join("deno")))
	case darwin:
		l.add(denoCache, machine.First(e.Var("DENO_DIR"), e.InHome("Library", "Caches", "deno")))
	default:
		l.add(denoCache, machine.First(e.Var("DENO_DIR"), xdgCache.Join("deno")))
	}

	switch {
	case windows:
		l.add(pipCache, machine.First(e.Var("PIP_CACHE_DIR"), localAppData.Join("pip", "Cache")))
	case darwin:
		l.add(pipCache, machine.First(e.Var("PIP_CACHE_DIR"), e.InHome("Library", "Caches", "pip")))
	default:
		l.add(pipCache, machine.First(e.Var("PIP_CACHE_DIR"), xdgCache.Join("pip")))
	}

	if windows {
		l.add(uvCache, machine.First(e.Var("UV_CACHE_DIR"), localAppData.Join("uv", "cache")))
	} else {
		l.add(uvCache, machine.First(e.Var("UV_CACHE_DIR"), xdgCache.Join("uv")))
	}
	return l.caches
}

type lister struct {
	env    machine.Env
	seen   map[string]bool
	caches []Cache
}

func (l *lister) add(k kind, p machine.Place) {
	for _, path := range l.env.Folders(p) {
		if l.seen[path] {
			continue
		}
		if l.seen == nil {
			l.seen = map[string]bool{}
		}
		l.seen[path] = true
		l.caches = append(l.caches, Cache{Path: path, Shown: l.env.Shown(path), What: whats[k], kind: k})
	}
}

func InProject(root, shown string) ([]Cache, error) {
	var out []Cache
	add := func(k kind, rel ...string) {
		path := filepath.Join(append([]string{root}, rel...)...)
		if info, err := os.Lstat(path); err != nil || !info.IsDir() {
			return
		}
		for i := range rel {
			if info, err := os.Lstat(filepath.Join(append([]string{root}, rel[:i+1]...)...)); err != nil || info.Mode()&os.ModeSymlink != 0 {
				return
			}
		}
		out = append(out, Cache{Path: path, Shown: shownUnder(shown, filepath.Join(rel...)), What: whats[k], kind: k})
	}
	add(yarnBerry, ".yarn", "cache")
	add(pnpmStore, "node_modules", ".pnpm-store")
	add(pnpmStore, ".pnpm-store")
	entries, err := os.ReadDir(root)
	if err != nil {
		return out, err
	}
	for _, e := range entries {
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 && e.Name() != "node_modules" && e.Name() != ".git" {
			add(yarnBerry, e.Name(), ".yarn", "cache")
		}
	}
	return out, nil
}

func shownUnder(root, rel string) string {
	rel = find.Printable(filepath.ToSlash(rel))
	if root == "" {
		return rel
	}
	return root + "/" + rel
}
