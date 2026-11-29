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

> **Status:** pre-release. There are no prebuilt binaries yet, and the hosted copy of the Index is not public yet: until it is, run Skim with `--index FILE`.

## Your project stays on your machine

Nothing from your project is ever sent to us. Skim reads your lockfiles and checks them locally, against a copy of the Index it keeps on your machine.

The only network request Skim makes is to download that copy:

- a `GET` of the Index file, with `User-Agent: blackmere/<version>` and, when it already has a copy, that copy's `ETag`, so the server can answer "not modified";
- no lockfile, package name, path, or anything else from your project is in it;
- at most once an hour. With `--index FILE` it makes no request at all.

You don't have to take our word for it: the only code in Skim that touches the network is [`indexsource`](indexsource/indexsource.go).

## Supported lockfiles

| Package manager | Files | Versions |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json` | lockfile v1, v2, v3 |
| pnpm | `pnpm-lock.yaml` | 5.3 to 9.0 |
| Yarn | `yarn.lock` | classic (v1) and Berry (v4 to v10) |
| pip | `requirements.txt` | pinned requirements (`==`, `===`) |

Run in a folder, Skim finds every lockfile beneath it. It never follows symbolic links.

## Building

Requires Go 1.27 or newer. There are no third-party dependencies.

```
git clone https://github.com/blackmeres/skim
cd skim
go build -o blackmere ./cmd/blackmere
```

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

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Everything was checked and nothing known was found |
| `1` | A known compromise was found |
| `2` | Something could not be checked. Never treat this as clean |

A lockfile that cannot be read, a version that cannot be compared, no Index, or one older than `--max-age`: each of these is exit 2, not 0.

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
