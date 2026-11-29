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

It makes three kinds of request, and none carries anything from your project:

- **the Index**, at most once an hour: a `GET` of the Index file, with `User-Agent: blackmere/<version>` and, when it already has a copy, that copy's `ETag`, so the server can answer "not modified". With `--index FILE` it makes no request at all;
- **the suspicious list** beside it, the same way and as often (see [Confirmed and suspicious](#confirmed-and-suspicious)). With `--index FILE` it is not asked for either: name it with `--suspicious FILE`;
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
| `--fail-on LEVEL` | The least sure finding that fails the run: `confirmed` (the default) or `suspicious` |
| `--index FILE` | Check against this copy of the Index and make no network request |
| `--index-url URL` | Download the Index from here (also `BLACKMERE_INDEX_URL`) |
| `--suspicious FILE` | Check against this suspicious list (with `--index`, the only way to have one) |
| `--suspicious-url URL` | Download the suspicious list from here (also `BLACKMERE_SUSPICIOUS_URL`) |
| `--max-age AGE` | Exit with 2 if the Index copy is older than this, e.g. `36h` or `3d` |
| `--set-aside FILE` | Read set-aside findings from this file (default `skim-set-aside.txt`) |
| `--no-set-aside` | Ignore any set-aside file |
| `--hook` | Print only what should stop a commit, and releases under review |
| `--install-hook` | Install a git pre-commit hook that runs `blackmere skim --hook` (with `--fail-on`, as given) |
| `--deep` | Also read what is installed, what the source names, and this machine's package caches |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Everything was checked and nothing that fails the run was found |
| `1` | A known compromise was found, or, with `--fail-on suspicious`, a release under review |
| `2` | Something could not be checked. Never treat this as clean |

A lockfile that cannot be read, a version that cannot be compared, no Index, or one older than `--max-age`: each of these is exit 2, not 0. With `--fail-on suspicious`, so is a run with no suspicious list to look in.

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

No account and no token: the same two commands work in any CI that has `curl` and `openssl`. To stop the job on releases under review as well, run `blackmere skim --fail-on suspicious`.

The Index's files and the downloads each answer **100 requests an hour from one address**, and say so in a `RateLimit-Policy` header; past that the answer is `429` with a `Retry-After`, and Skim says in plain words how long until it may ask again. A machine that keeps its copy asks for the Index and the list at most once an hour each. Runners that start empty and share one address each ask afresh, so keep `~/.cache/blackmere` between runs (your CI's cache step), or download the two files once and pass them with `--index FILE --suspicious FILE`.

### Setting a finding aside

To accept a finding for now, add it to `skim-set-aside.txt` in the folder Skim runs in, with a reason and an expiry date no more than a year away:

```
node-ipc@10.1.1
note     "not in the built app"
until    2027-01-01
```

npm packages are written `name@version`, PyPI packages `name==version`. Blocks are separated by a blank line and lines starting with `#` are ignored. A file with any error in it sets nothing aside.

## Confirmed and suspicious

A finding is one of two levels:

- **confirmed**: the Index flags it. A known compromise, on the public record (or the Index's own reviewed list). Every finding before 0.3.0 was one.
- **suspicious**: a release Blackmere's watcher flagged when it was published, that a review could not clear. It is not proven, and it stays on the list for 14 days at most; one that is proven becomes confirmed. A flag that is cleared never reaches the list.

By default only a confirmed finding fails the run. A suspicious one is shown, marked for review, and leaves the exit code alone. Here with a list made for this example (`blackmere-example` is not a real package):

```
$ blackmere skim
package-lock.json         2 packages
Checking                  2/2

! blackmere-example@1.0.0  suspicious, not proven
  why                     Obfuscated code that starts a shell, new in this release.
  flagged                 2026-11-29 by Blackmere's watcher; under review until 2026-12-13

✓ every other package     clear

0 compromised. 1 suspicious, for review. Exit code 0.
```

`--fail-on suspicious` fails it on both: the same run ends with 1. In the JSON every finding has a `level`, and the releases under review are in `for_review`, each with `why` and `under_review_until`. A finding of either level can be set aside the same way. When the list cannot be had, a run says so on standard error and its report is as it would be without one, unless it fails on suspicious, when it is not checked (exit 2).

## The Index

The Index is a single file signed with Ed25519. Skim verifies the signature before reading anything in it, keeps the last good copy in your user cache folder, and refuses a copy that is older than the one it has. The suspicious list is a second file signed the same way, by the same key, as a different kind of file: neither can be passed off as the other, and versions of Skim from before the list never read it. The public key is in [`indexkeys`](indexkeys).

## Development

```
go test ./...
```

`scripts/gates` runs every check, each in a pinned container with no network: formatting, `go vet` (also for the WebAssembly build), the tests, a check that only the standard library is used, fuzzing, and a reproducible build (the same commit always produces the same binaries). It needs Docker.

## License

Skim is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). You can use it, change it, fork it and share it for any noncommercial purpose, as long as every copy keeps the `Required Notice` line at the top of the license, which credits [Blackmere](https://blackmere.dev).

Commercial use needs our permission. To ask, open an issue on this repository.

<p align="center"><sub>Skim is part of <a href="https://blackmere.dev">Blackmere</a>.</sub></p>
