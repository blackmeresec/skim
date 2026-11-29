# Samples for the requirements.txt reader

Every `*.txt` here is read by the tests in `../requirements_test.go`, which check the exact
packages, lines and counts each one gives, and seeds `FuzzRead`.

## Made by the real tools

All four were made on 2026-11-26 in throwaway containers of one image,
`python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e`
(Python 3.13.18, pip 26.2.2), run from a `work/` folder here that was deleted afterwards.
Only wheels were installed or resolved (`--only-binary=:all:`), so no package's build code
ran. Each output was renamed for what it is; nothing in them was edited.

The input of the three compilers was `in.txt`, made with `printf 'requests\nflask\n' > in.txt`.

### pip-freeze.txt

pip 26.2.2, `pip freeze` after installing three packages from wheels (saved as `freeze.txt`):

```
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w -e HOME=/tmp python:3.13-alpine \
  sh -c 'python -m venv /tmp/v && /tmp/v/bin/pip install -q --only-binary=:all: requests flask "pydantic<3" && /tmp/v/bin/pip freeze > freeze.txt'
```

### pip-compile-hashes.txt

pip-tools 7.7.0. Its `pip-compile` has no `--only-binary` of its own, so the option goes to pip
through `--pip-args`, and pip-compile writes it into the file as an option line (saved as
`compiled-hashes.txt`):

```
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w -e HOME=/tmp python:3.13-alpine \
  sh -c 'python -m venv /tmp/v && /tmp/v/bin/pip install -q --only-binary=:all: pip-tools && /tmp/v/bin/pip-compile -q --generate-hashes --pip-args "--only-binary=:all:" -o compiled-hashes.txt in.txt'
```

### uv-pip-compile-hashes.txt

uv 0.13.10, with the index it used written into the file (saved as `uv-compiled.txt`):

```
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w -e HOME=/tmp python:3.13-alpine \
  sh -c 'python -m venv /tmp/v && /tmp/v/bin/pip install -q --only-binary=:all: uv && /tmp/v/bin/uv pip compile -q --no-cache --only-binary :all: --generate-hashes --emit-index-url -o uv-compiled.txt in.txt'
```

### poetry-export-hashes.txt

Poetry 2.5.2 with poetry-plugin-export 1.10.2 (poetry-core 2.5.0): `poetry lock`, then
`poetry export`, from this `pyproject.toml` (saved as `poetry-export.txt`):

```
[project]
name = "sample"
version = "0.1.0"
requires-python = ">=3.9"
dependencies = ["requests", "flask"]

[tool.poetry]
package-mode = false
```

```
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w -e HOME=/tmp python:3.13-alpine \
  sh -c 'python -m venv /tmp/v && /tmp/v/bin/pip install -q --only-binary=:all: poetry poetry-plugin-export && /tmp/v/bin/poetry lock -q --no-interaction && /tmp/v/bin/poetry export --no-interaction -f requirements.txt --output poetry-export.txt'
```

## Made or edited by hand

### hand-mixed.txt

Written by hand: option lines (`-r`, `--requirement=`, `-c`, `--only-binary`,
`--find-links`, `--trusted-host`, `--pre`), six pins (one with spaces around `==`, one with
extras and a marker, one `===`, one in parentheses, one continued onto a `--hash` line), seven
lines without one exact version (`>=`, a bare name, `!=`, two clauses, `==3.*`, `~=`, a name
with extras only), and eight packages that do not come from a registry (`-e git+`,
`--editable ./`, `git+`, `hg+`, the address of a wheel, `./vendor`, `file:`, and
`name @ address`). The addresses are made up; the `--hash` is the real one for certifi
2026.11.20 from `pip-compile-hashes.txt`. The counts are spelled out in the test.

### hand-internal-index.txt

`pip-freeze.txt` with one line put in front of it:
`--index-url https://pypi.internal.example/simple`.

### hand-compromised.txt

`pip-freeze.txt` with two lines put in by hand, where `pip freeze` would sort them:
`ctx==0.2.2` after `click==8.5.1`, and `mistralai==2.4.6` after `MarkupSafe==3.0.4`. Both are
known compromises. Only the text was edited: neither was installed, resolved or downloaded,
in a container or anywhere.
