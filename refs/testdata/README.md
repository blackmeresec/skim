# Samples for refs

Every file here is read by `../refs_test.go`, which checks the exact packages, lines, unpinned and not-from-a-registry counts each gives, and seeds `FuzzRead`.

## real/: files from public projects, unchanged

Fetched on 2026-11-29 with `curl -fsSL`, kept byte for byte at the path they have in their project. Nothing in them was run.

| File | Source | Licence |
| --- | --- | --- |
| `real/pip/.github/workflows/ci.yml` | `https://raw.githubusercontent.com/pypa/pip/main/.github/workflows/ci.yml` | MIT (pip's `LICENSE.txt`) |
| `real/fresh/deno.json` | `https://raw.githubusercontent.com/denoland/fresh/main/deno.json` | MIT (Fresh's `LICENSE`) |
| `real/python/Dockerfile` | `https://raw.githubusercontent.com/docker-library/python/master/3.13/slim-bookworm/Dockerfile` | MIT (docker-library/python's `LICENSE`) |
| `real/pep723-example.py` | the example script of PEP 723, `https://raw.githubusercontent.com/python/peps/main/peps/pep-0723.rst` lines 177 to 190, with the reStructuredText indent of four spaces taken off | public domain or CC0-1.0 (the PEP's own words) |

What each shows:
- **pip's CI**: `python -m pip install .` (a folder, not from a registry, six times), `python -m pip install nox` (no version, six times), `pipx run check-sdist` (no version).
- **Fresh's deno.json**: 25 `npm:` specifiers in an import map, 3 at an exact version and 22 at a range, beside `jsr:` specifiers, which are not npm and not read.
- **Python's official Dockerfile**: a long real one with no install command in it: nothing.
- **PEP 723's example**: a script block with two dependencies, neither at an exact version.

## written/: files written for these tests

Each pattern the reader reads, and each it must not. Written by hand on 2026-11-29. `node-ipc@10.1.1` in `app.ts` is a known-compromised version, named in a comment, as a reader must still find it there. It is only text: nothing was downloaded.

- `app.ts`: `npm:` specifiers (plain, scoped, with a subpath, unpinned); every CDN address form (esm.sh with build prefixes and `*`, jsDelivr, unpkg, Skypack and its fixed form, jspm, esm.run); unpinned, `@latest` and range CDN addresses; esm.sh's `gh/` (not npm); an import in a comment; `npm:` not inside quotes (not read).
- `index.html`: CDN addresses in `<link>` and `<script>` tags, an unpinned one, and `cdn.polyfill.io` (not an npm CDN).
- `script.py`: a PEP 723 block across lines, with a literal string, a comment holding a `]`, extras, a range, a git address, a `[tool.uv]` table whose own `dependencies` key is not the script's, and a second block that is never closed.
- `setup.sh`: every install command form (pip, `python3 -m pip`, `uv pip`, uvx with `@version` and `@latest`, pipx install and `run --spec`, npm with `-g` and `--registry`, npx, pnpm dlx, yarn global add, bun add, bunx, deno add), an `--index-url`, `-r FILE`, git, folder and archive arguments, shell variables, a `curl` of a CDN address, and an `echo` of a command (a quoted word: not read).
- `Dockerfile`: RUN with continuations, a comment and an empty line inside, exec form, `--mount`, two commands joined, `ADD` of a CDN address, a commented-out RUN and a COPY that only looks like a command.
- `Makefile`: a recipe with make's `@`.
- `.github/workflows/ci.yml`: a one-line `run:` and a block `run: |`.
- `package.json`: scripts, one pinned, one not, one not a string; dependencies (not read here).
- `notebook.ipynb`: `!pip` and `%pip` in code cells, and in a markdown cell (not read).
- `deno.json`: an import map with `npm:`, an esm.sh address and `jsr:`.
- `bin/deploy`: a script with no extension, read by its `#!` line; `bin/NOTES`: a file with no extension and no `#!`, not read.
