# Samples for installed

Real installed trees, made on 2026-11-29 by the real tools in throwaway containers on the build host, trimmed to what the reader reads: every `package.json`, `METADATA`, `pyvenv.cfg`, and every link the tool made, kept as the tool wrote them. Everything else (the packages' code) was left out. Read by `../installed_test.go`, and every manifest seeds the fuzz targets.

Each container ran with `--rm --cap-drop ALL --security-opt no-new-privileges:true`, `HOME` inside it, the work folder mounted at `/w`. No package's own scripts ran (`--ignore-scripts`; pip only took wheels, `--only-binary=:all:`). Only harmless packages: `ms`, `debug`, `left-pad`, `lodash` (under an alias), `@types/node`, `six`, `idna`, `click`, `PyYAML`.

## npm: `npm/`

`node:26.13.1-slim` (npm 11.20.0):

```
npm init -y && npm install --ignore-scripts --no-audit --no-fund ms@2.1.3 debug@2.6.9 my-alias@npm:lodash@4.17.21 @types/node@20.11.30 left-pad@1.3.0
```

Shows a scoped package (`@types/node`, and `undici-types`, which it brings), lodash installed under the name `my-alias`, and `ms` at two versions: 2.1.3 at the top, 2.0.0 nested inside `debug`, which needs it.

## pnpm, yarn 1, yarn 4, bun: `pnpm/`, `yarn1/`, `yarn4/`, `bun/`

`node:22`, in four project folders each with `{"dependencies":{"ms":"2.1.3","debug":"2.6.9","left-pad":"1.3.0"}}`; `COREPACK_ENABLE_DOWNLOAD_PROMPT=0`:

```
cd pnpm  && corepack pnpm@9.15.0 install --ignore-scripts
cd yarn1 && corepack yarn@1.22.22 install --ignore-scripts --non-interactive
cd yarn4 && corepack yarn@4.5.3 install          # .yarnrc.yml: nodeLinker: node-modules, enableScripts: false
npm install --ignore-scripts @oven/bun-linux-x64@1.1.38 && cd bun && .../bin/bun install --ignore-scripts   # bun 1.1.38
```

pnpm's top-level `node_modules/<name>` are links into `node_modules/.pnpm/<name>@<version>/node_modules/<name>`, and a package's dependencies are links beside it (`.pnpm/debug@2.6.9/node_modules/ms`): the reader reads the real folders and follows none of the links. yarn 1, yarn 4 with the node-modules linker and bun lay node_modules out as npm does.

## Python: `python/`

`python:3.13-alpine` (Python 3.13.18, pip 26.2.2), `HOME=/w/home`:

```
python -m venv /w/project/.venv && /w/project/.venv/bin/pip install --only-binary=:all: six==1.16.0 idna==3.6 click==8.1.7
pip install --only-binary=:all: --target /w/project/vendored six==1.16.0
pip install --only-binary=:all: --user --break-system-packages idna==3.6
pip install --only-binary=:all: --target /w/pep582/__pypackages__/3.13/lib six==1.16.0
```

- `project/.venv`: a virtual environment, found by its `pyvenv.cfg`. Its `lib64` and `bin/python*` are links venv made (to `lib` and to the image's Python): never followed.
- `project/vendored`: pip `--target`, a folder of packages found by the `.dist-info` folders in it.
- `home/.local/lib/python3.13/site-packages`: pip `--user`.
- `pep582/__pypackages__/3.13/lib`: PEP 582's layout.

## Debian: `debian/dist-packages`

`debian:trixie-slim`, run with Docker's default capabilities (apt needs them) and `no-new-privileges`:

```
apt-get update && apt-get install -y --no-install-recommends python3-six python3-idna python3-yaml
```

The `METADATA` of each `.dist-info` in `/usr/lib/python3/dist-packages`, copied out (python3-six 1.17.0-1, python3-idna 3.10-1+deb13u1, python3-yaml 6.0.2-1+b2). apt ran Debian's own maintainer scripts: the distribution's, not those of a package being checked. Debian 13 writes `.dist-info`, not `.egg-info`.

## Written by hand: `eggs/`

The older `.egg-info` forms, which no tool here writes any more without building a package from source (which these samples never do): a folder `oldpkg-1.0.egg-info/PKG-INFO`, with a body after the header block that holds a second `Version:` the reader must not take, and a file `flat-2.0.egg-info`. Both in the core metadata format (packaging.python.org/en/latest/specifications/core-metadata/).
