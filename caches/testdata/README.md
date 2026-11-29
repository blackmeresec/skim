# Samples for caches

Real caches, made on 2026-11-29 by the real tools in throwaway containers on the build host, trimmed to what the reader reads: npm's index files, the manifests and archives each reader opens. Nothing else of the packages' code is kept. Read by `../caches_test.go` (each copied to a folder of the test's own with every file dated 2026-11-01, so that a date read from a file's time is the same everywhere), and the archives and index files seed the fuzz targets.

Each container ran with `--rm --cap-drop ALL --security-opt no-new-privileges:true` and `HOME` set to a folder inside the work folder, so that each tool wrote its cache there. No package's own scripts ran (`--ignore-scripts`; pip and uv only took wheels). Only harmless packages: `ms@2.1.3`, `left-pad@1.3.0`, `@types/node@20.11.30` (and `undici-types@5.26.5`, which it brings), `six==1.16.0`, `idna==3.6`. In node projects the manifest was `{"dependencies":{"ms":"2.1.3","left-pad":"1.3.0","@types/node":"20.11.30"}}`.

| Folder | Tool | What was run | Kept |
| --- | --- | --- | --- |
| `npm/.npm` | npm 10.9.9 (`node:22`) | `npm install --ignore-scripts --no-audit --no-fund` | `_cacache/index-v5/**`: the index, whose lines hold each download's address and time (2026-11-29) |
| `yarn1/yarn` | yarn 1.22.22, as uid 1000 (`node:22`, corepack) | `corepack yarn@1.22.22 install --ignore-scripts --non-interactive` | `v6/npm-*/node_modules/**/package.json`. As root, the same yarn keeps its cache in `/usr/local/share/.cache/yarn/v6` instead (`yarn cache dir` as root said so), which is why OnMachine lists both. |
| `yarn4/berry/cache` | yarn 4.5.3 (`node:22`, corepack, `enableScripts: false`) | `corepack yarn@4.5.3 install` | the zips of `ms` and `left-pad` from the global cache `~/.yarn/berry/cache` (the others are larger and show nothing more) |
| `pnpm9/store` | pnpm 9.15.0 (`node:22`, corepack) | `corepack pnpm@9.15.0 install --ignore-scripts` | `v3/files/*/*-index.json` from `~/.local/share/pnpm/store` |
| `pnpm10/store` | pnpm 10.4.1 (`node:22`, corepack) | `corepack pnpm@10.4.1 install --ignore-scripts` | `v10/index/*/*.json` from the same place |
| `bun/cache` | bun 1.1.38 (`@oven/bun-linux-x64@1.1.38`, installed with npm `--ignore-scripts`, its binary run) | `bun install --ignore-scripts` | `*@*@@@1/package.json` and `@types/node@20.11.30@@@1/package.json` from `~/.bun/install/cache` |
| `deno/deno` | Deno 2.1.4 (`@deno/linux-x64-glibc` from npm's `deno@2.1.4`, installed with `--ignore-scripts`, its binary run) | `deno cache main.ts`, where main.ts imports `npm:ms@2.1.3` and `npm:left-pad@1.3.0` | `npm/registry.npmjs.org/*/*/package.json` from `~/.cache/deno` |
| `pip/pip` | pip 26.2.2 (`python:3.13-alpine`) | `pip install --only-binary=:all: six==1.16.0 idna==3.6` into a venv | all of `http-v2`: two wheels (zip bodies), two core metadata files pip fetched while resolving (not packages), and three gzipped JSON index pages (not packages) |
| `uv/uv` | uv 0.5.11 (the `uv` wheel, pip `--only-binary=:all:`) | `uv pip install --no-build six==1.16.0 idna==3.6` into a venv | `archive-v0/*/*.dist-info/METADATA` from `~/.cache/uv` |

## Placed by hand

- `pip/pip/http-v2/0/0/0/0/0/six-sdist.body`: six 1.16.0's real source distribution, `https://files.pythonhosted.org/packages/source/s/six/six-1.16.0.tar.gz` (SHA-256 `1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926`), fetched with `curl` and named as pip names a body. pip itself was not used to get it: preparing a source distribution's metadata runs its build code. The reader does not depend on the body's name.

The hostile cases (a torn index line, a line of 2 MiB, a key with a control character, an address on another registry, zips too large or with too many members or none, a fake zip, gzip bombs, a tar with its PKG-INFO too deep, links) are made by the tests themselves, in folders of their own. `node-ipc@10.1.1` in `TestNPMIndex` is an index line written by hand: a known-compromised name and version as text, nothing downloaded.
