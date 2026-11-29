<p align="center">
  <a href="https://blackmere.dev">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/blackmere-dark.svg">
      <img src=".github/blackmere-light.svg" alt="Blackmere" width="64" height="64">
    </picture>
  </a>
</p>

<h1 align="center">Skim</h1>

<p align="center">
  Check your lockfiles against a signed index of known npm and PyPI supply-chain compromises.<br>
  <strong>It runs on your machine. Nothing from your project is ever sent to us.</strong>
</p>

<p align="center">
  <a href="https://blackmere.dev">blackmere.dev</a>
  &nbsp;·&nbsp;
  <a href="https://skim.blackmere.dev">Skim in the browser</a>
  &nbsp;·&nbsp;
  <a href="https://research.blackmere.dev">Research</a>
</p>

---

Skim checks every package pinned in a project's lockfiles against the Blackmere Index, a signed list of known supply-chain compromises in npm and PyPI packages.

```
$ blackmere skim
package-lock.json         72 packages
Checking                  72/72

✗ node-ipc@10.1.1         compromised
  move to                 10.1.3

1 compromised. Exit code 1.
```

## Install

```
curl -fsSL https://skim.blackmere.dev/install.sh | sh
```

Linux and macOS, on amd64 and arm64. The installer asks for no administrator rights. It installs `blackmere` into `$BLACKMERE_INSTALL_DIR` if you set it; else over a `blackmere` that is already installed, so you can run it again at any time to update or repair it; else into `/usr/local/bin` when run as root and `~/.local/bin` otherwise. It never puts the program over a link. Before it puts anything in place it checks the release's signature with `openssl` and the program's SHA-256; if either does not hold, nothing is installed. [Read it first](https://skim.blackmere.dev/install.sh) if you like: it is short.

Releases are signed with one key. Its fingerprint (the SHA-256 of the public key in DER) is

```
8ba12bf7a79c773ffb7ce7b05af62d7690cbeb401c3f62e096c77eab3bf5a9ce
```

and you can hold the installer to it: `curl -fsSL https://skim.blackmere.dev/install.sh | sed -n '/BEGIN PUBLIC KEY/,/END PUBLIC KEY/p' | openssl pkey -pubin -outform DER | sha256sum`. Each release's folder (`https://skim.blackmere.dev/releases/<version>/`) has a `RELEASE.md` that says how to download and check it by hand, including on Windows.

## Updates

Skim keeps itself up to date. After a run it checks, at most once a day, whether there is a newer release, and if there is, downloads it, checks it exactly as the installer does, and replaces itself in one step. It never does this in CI (when `CI` or a similar variable is set), in a commit hook (`--hook`), for a program (`--json`), with `--index`, or when `BLACKMERE_NO_UPDATE=1`. Where you cannot replace it (root installed it), it tells you what to run instead. `blackmere update` updates now; `blackmere update --check` only says whether there is a newer release.

Before a release is published, every earlier release, installed by its own installer, is updated to it in every one of these ways, so an old install is never stranded.

## Your project stays on your machine

Nothing from your project is ever sent to us. Skim reads your lockfiles and checks them locally, against a copy of the Index it keeps on your machine.

It makes two kinds of request, and neither carries anything from your project:

- **the Index**, at most once an hour: a `GET` of the Index file, with `User-Agent: blackmere/<version>` and, when it already has a copy, that copy's `ETag`, so the server can answer "not modified". With `--index FILE` it makes no request at all;
- **the newest version of Skim**, at most once a day: a `GET` of `https://skim.blackmere.dev/releases/latest.txt`, with the same `User-Agent`. Only when that names a newer release does it download that release.

No lockfile, package name, path, or anything else from your project is in any of them. You don't have to take our word for it: the only code in Skim that touches the network is [`indexsource`](indexsource/indexsource.go) and [`update`](update/update.go). `--deep` reads more of your machine, and sends nothing more: it makes the same requests as any other run.

## Supported lockfiles

| Package manager | Files | Versions |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json` | lockfile v1, v2, v3 |
| pnpm | `pnpm-lock.yaml` | 5.3 to 9.0 |
| Yarn | `yarn.lock` | classic (v1) and Berry (v4 to v10) |
| pip | `requirements.txt` | pinned requirements (`==`, `===`) |

Run in a folder, Skim finds every lockfile beneath it. It never follows symbolic links.

## Deeper: `--deep`

Not everything a project runs is in a lockfile. Some code imports straight from a CDN or from `npm:`, a Python script carries its dependencies in a comment block, and a Dockerfile runs `pip install`. A package the lockfile moved off can still be installed, and a compromised version you removed months ago is still in your package manager's cache. `blackmere skim --deep` reads all of it, on your machine:

- **What is installed**, which is what an `import` actually loads: every `node_modules` (npm, pnpm, Yarn, bun) and Python environment in the project, and the machine's shared ones (global npm, npx, the system's and your Python, pyenv, conda, pipx and uv tools). A package installed but no longer in the lockfile beside it is marked as left over.
- **What the source names**: `npm:` imports, CDN addresses (esm.sh, jsDelivr, unpkg, Skypack, jspm), PEP 723 script blocks, and install commands (`pip install`, `uvx`, `npm install`, `npx` and the rest) in scripts, Dockerfiles, Makefiles, CI files, `package.json` scripts and notebooks. An exact version is checked; one without a version is counted, because it fetches whatever is newest.
- **What this machine downloaded**: the caches of npm, Yarn, pnpm, bun, Deno, pip and uv. A compromised version there was downloaded on this machine, even if every project has moved off it. npm's cache keeps the date, and Skim shows it.

```
$ blackmere skim --deep
In this project
  node_modules          ✗ 1 compromised (8 packages)
  Dockerfile            ✗ 1 compromised (3 of 4 checked)

On this machine
  ~/.npm (npm's cache)  ✗ 1 compromised (5 packages)

node_modules
✗ node-ipc@10.1.1         compromised
  move to                 10.1.3
  installed at            node_modules/node-ipc

Dockerfile
  not checked             1 with no exact version
✗ ctx==0.1.2              compromised
  move to                 the record names no version
  named at                Dockerfile:3

~/.npm (npm's cache)
✗ node-ipc@10.1.1         compromised
  move to                 10.1.3
  downloaded              2022-03-16, into npm's cache
  if it was installed     its code may have run on this machine

3 compromised. Exit code 1.
```

It never runs a package, and reads only names and versions: a manifest, an index line, the metadata inside an archive.

## Building

Requires Go 1.27 or newer. There are no third-party dependencies.

```
git clone https://github.com/blackmeresec/skim
cd skim
go build -o blackmere ./cmd/blackmere
```

Releases are built from this repository: each release's `RELEASE.md` names the commit and the pinned build image, and `scripts/release` run on that commit gives the same programs, byte for byte.

## Usage

```
blackmere skim [options] [path ...]
```

| Option | |
|---|---|
| `--json` | Print the result as JSON |
| `--index FILE` | Check against this copy of the Index and make no network request |
| `--index-url URL` | Download the Index from here (also `BLACKMERE_INDEX_URL`) |
| `--max-age AGE` | Exit with 2 if the Index copy is older than this, e.g. `36h` or `3d` |
| `--set-aside FILE` | Read set-aside findings from this file (default `skim-set-aside.txt`) |
| `--no-set-aside` | Ignore any set-aside file |
| `--hook` | Print only what should stop a commit |
| `--install-hook` | Install a git pre-commit hook that runs `blackmere skim --hook` |
| `--deep` | Also read what is installed, what the source names, and this machine's package caches |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Everything was checked and nothing known was found |
| `1` | A known compromise was found |
| `2` | Something could not be checked. Never treat this as clean |

A lockfile that cannot be read, a version that cannot be compared, no Index, or one older than `--max-age`: each of these is exit 2, not 0.

### In CI

Install it, then run it. Exit 1 or 2 stops the job, and in CI Skim never updates itself. `BLACKMERE_INSTALL_DIR` puts the program in one known place whether the job runs as a user or as root:

```yaml
steps:
  - run: npm ci
  - run: |
      curl -fsSL https://skim.blackmere.dev/install.sh \
        | BLACKMERE_INSTALL_DIR="$HOME/.local/bin" sh
  - run: $HOME/.local/bin/blackmere skim
  - run: npm run build
```

No account and no token: the same two commands work in any CI that has `curl` and `openssl`.

### Setting a finding aside

To accept a finding for now, add it to `skim-set-aside.txt` in the folder Skim runs in, with a reason and an expiry date no more than a year away:

```
node-ipc@10.1.1
note     "not in the built app"
until    2027-01-01
```

npm packages are written `name@version`, PyPI packages `name==version`. Blocks are separated by a blank line and lines starting with `#` are ignored. A file with any error in it sets nothing aside.

## The Index

The Index is a single file signed with Ed25519. Skim verifies the signature before reading anything in it, keeps the last good copy in your user cache folder, and refuses a copy that is older than the one it has. The public key is in [`indexkeys`](indexkeys).

## Development

```
go test ./...
```

`scripts/gates` runs every check, each in a pinned container with no network: formatting, `go vet` (also for the WebAssembly build), the tests, a check that only the standard library is used, fuzzing, and a reproducible build (the same commit always produces the same binaries). It needs Docker.

## License

Skim is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). You can use it, change it, fork it and share it for any noncommercial purpose, as long as every copy keeps the `Required Notice` line at the top of the license, which credits [Blackmere](https://blackmere.dev).

Commercial use needs our permission. To ask, open an issue on this repository.

<p align="center"><sub>Skim is part of <a href="https://blackmere.dev">Blackmere</a>.</sub></p>
