package installed

import "blackmere.dev/skim/machine"

func OnMachine(e machine.Env) []Tree {
	l := lister{env: e}
	if e.GOOS == "windows" {
		l.windowsTrees()
	} else {
		l.posixTrees()
	}
	return l.trees
}

type lister struct {
	env   machine.Env
	seen  map[string]bool
	trees []Tree
}

func (l *lister) add(kind string, p machine.Place) {
	for _, path := range l.env.Folders(p) {
		if l.seen[path] {
			continue
		}
		if l.seen == nil {
			l.seen = map[string]bool{}
		}
		l.seen[path] = true
		l.trees = append(l.trees, Tree{Path: path, Shown: l.env.Shown(path), Kind: kind})
	}
}

func (l *lister) posixTrees() {
	e := l.env
	darwin := e.GOOS == "darwin"

	l.add(NodeModules, e.Var("NPM_CONFIG_PREFIX", "lib", "node_modules"))
	l.add(NodeModules, e.Var("npm_config_prefix", "lib", "node_modules"))
	l.add(NodeModules, e.System("usr", "local", "lib", "node_modules"))
	l.add(NodeModules, e.System("usr", "lib", "node_modules"))
	l.add(NodeModules, e.System("opt", "homebrew", "lib", "node_modules"))
	l.add(NodeModules, e.InHome(".npm-global", "lib", "node_modules"))
	l.add(NodeModules, machine.First(e.Var("NVM_DIR"), e.InHome(".nvm")).Join("versions", "node", "*", "lib", "node_modules"))
	fnm := machine.First(e.Var("FNM_DIR"), e.Var("XDG_DATA_HOME", "fnm"), e.InHome(".local", "share", "fnm"))
	if darwin {
		fnm = machine.First(e.Var("FNM_DIR"), e.InHome("Library", "Application Support", "fnm"))
	}
	l.add(NodeModules, fnm.Join("node-versions", "*", "installation", "lib", "node_modules"))

	l.add(NodeModules, machine.First(e.Var("npm_config_cache"), e.InHome(".npm")).Join("_npx", "*", "node_modules"))

	for _, prefix := range []machine.Place{e.System("usr", "lib"), e.System("usr", "local", "lib")} {
		l.add(PythonEnv, prefix.Join("python3*", "site-packages"))
		l.add(PythonEnv, prefix.Join("python3*", "dist-packages"))
	}
	l.add(PythonEnv, machine.First(e.Var("PYTHONUSERBASE"), e.InHome(".local")).Join("lib", "python3*", "site-packages"))
	if darwin {
		l.add(PythonEnv, machine.First(e.Var("PYTHONUSERBASE"), e.InHome("Library", "Python", "3.*")).Join("lib", "python", "site-packages"))
		l.add(PythonEnv, e.System("Library", "Frameworks", "Python.framework", "Versions", "*", "lib", "python3*", "site-packages"))
		l.add(PythonEnv, e.System("opt", "homebrew", "lib", "python3*", "site-packages"))
	}

	l.add(PythonEnv, machine.First(e.Var("PYENV_ROOT"), e.InHome(".pyenv")).Join("versions", "*", "lib", "python3*", "site-packages"))
	for _, conda := range []string{"miniconda3", "anaconda3", "miniforge3", "mambaforge"} {
		l.add(PythonEnv, e.InHome(conda, "lib", "python3*", "site-packages"))
		l.add(PythonEnv, e.InHome(conda, "envs", "*", "lib", "python3*", "site-packages"))
	}

	data := machine.First(e.Var("XDG_DATA_HOME"), e.InHome(".local", "share"))
	if darwin {
		data = e.InHome("Library", "Application Support")
	}
	for _, pipx := range []machine.Place{e.Var("PIPX_HOME"), data.Join("pipx"), e.InHome(".local", "pipx")} {
		l.add(PythonEnv, pipx.Join("venvs", "*", "lib", "python3*", "site-packages"))
	}

	l.add(PythonEnv, machine.First(e.Var("UV_TOOL_DIR"), e.Var("XDG_DATA_HOME", "uv", "tools"), e.InHome(".local", "share", "uv", "tools")).Join("*", "lib", "python3*", "site-packages"))
}

func (l *lister) windowsTrees() {
	e := l.env

	l.add(NodeModules, e.Var("NPM_CONFIG_PREFIX", "node_modules"))
	l.add(NodeModules, e.Var("APPDATA", "npm", "node_modules"))
	l.add(NodeModules, machine.First(e.Var("npm_config_cache"), e.Var("LOCALAPPDATA", "npm-cache")).Join("_npx", "*", "node_modules"))

	l.add(PythonEnv, e.Var("LOCALAPPDATA", "Programs", "Python", "Python3*", "Lib", "site-packages"))
	l.add(PythonEnv, e.Var("APPDATA", "Python", "Python3*", "site-packages"))

	for _, pipx := range []machine.Place{e.Var("PIPX_HOME"), e.Var("LOCALAPPDATA", "pipx", "pipx"), e.InHome(".local", "pipx"), e.InHome("pipx")} {
		l.add(PythonEnv, pipx.Join("venvs", "*", "Lib", "site-packages"))
	}
	l.add(PythonEnv, machine.First(e.Var("UV_TOOL_DIR"), e.Var("APPDATA", "uv", "data", "tools")).Join("*", "Lib", "site-packages"))
}
