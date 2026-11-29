# Samples of pnpm-lock.yaml

Every file here but two was written by the real pnpm, in a throwaway container, on 2026-11-26,
with `--lockfile-only --ignore-scripts`: pnpm fetched registry metadata (and, for a dependency
from git, the repository's archive) and ran nothing. The two others were made by hand from a
copy of a real one and say so below. The lockfile is the file `pnpm-lock.yaml` the run wrote,
renamed.

## How they were made

Each sample had its own empty folder with the `package.json` (and `pnpm-workspace.yaml`) given
below, and one of these two commands, run from that folder:

```
# A: pnpm reads the project from its working folder.
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w \
  -e HOME=/tmp -e npm_config_cache=/tmp/c IMAGE sh -c 'npx --yes pnpm@VERSION install --lockfile-only --ignore-scripts'

# B: the same, from /tmp, for projects whose package.json pins pnpm (npm itself refuses to
#    run npx in a project whose devEngines names another package manager).
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /tmp \
  -e HOME=/tmp -e npm_config_cache=/tmp/c IMAGE sh -c 'npx --yes pnpm@VERSION -C /w install --lockfile-only --ignore-scripts'
```

IMAGE is `node:22-alpine` (Node 22.23.5), except as said. The pnpm versions npm gave were:
pnpm@6 = 6.35.1, pnpm@7 = 7.33.5, pnpm@8 = 8.15.9, pnpm@9 = 9.15.9, pnpm@12 = 12.23.0, the
newest pnpm on that day.

The projects (`package.json`, and `pnpm-workspace.yaml` where there is one):

- **express**: `{"name":"sample","version":"1.0.0","dependencies":{"express":"^4","chalk":"^5","@types/node":"^20","react-dom":"^18","react":"^18"}}`
- **peers**: `{"name":"peers-sample","version":"1.0.0","dependencies":{"react":"18.3.1","react-dom":"18.3.1","@testing-library/react":"14.3.1"}}`. @testing-library/react has react-dom as a peer, which has react as its own: nested peers.
- **workspace**: a root `{"name":"ws-root","version":"0.0.0","private":true,"dependencies":{"chalk":"5.6.2"}}`, `pnpm-workspace.yaml` of `packages: ['packages/*']`, and two members that depend on each other: `packages/a/package.json` = `{"name":"@ws/a","version":"1.0.0","dependencies":{"@ws/b":"workspace:*","ms":"2.1.3","local-thing":"file:../../local-thing"}}`, `packages/b/package.json` = `{"name":"@ws/b","version":"1.0.0","dependencies":{"@ws/a":"workspace:*","is-number":"7.0.0"}}`, and a folder `local-thing/package.json` = `{"name":"local-thing","version":"0.1.0"}`.
- **alias**: `{"name":"alias-sample","version":"1.0.0","dependencies":{"my-alias":"npm:lodash@4.17.21","@my/scoped-alias":"npm:@types/ms@0.7.34","ms":"2.1.3"}}`
- **github** (git from GitHub, and an address on the public registry): `{"name":"git-sample","version":"1.0.0","dependencies":{"is-number":"github:jonschlinkert/is-number#98e8ff1da1a89f93d1397a24d7413ed15421c139","ms":"https://registry.npmjs.org/ms/-/ms-2.1.2.tgz","chalk":"5.6.2"}}`
- **git** (a git server that is not a known host, which pnpm records as `type: git`): `{"name":"gitrepo-sample","version":"1.0.0","dependencies":{"local-git-pkg":"git://127.0.0.1/local-git-pkg.git#v2.0.0","ms":"2.1.3"}}`. IMAGE was `node:22` (Debian, which has git), and before pnpm the container made the repository and served it on 127.0.0.1 with git's own daemon, inside the container:
  ```
  mkdir -p /tmp/repo/src && cd /tmp/repo/src && git init -q -b main
  printf '{"name":"local-git-pkg","version":"2.0.0"}' > package.json && git add package.json
  GIT_COMMITTER_DATE=2026-01-01T00:00:00Z git -c user.email=s@example.invalid -c user.name=sample commit -q -m one --date=2026-01-01T00:00:00Z
  git tag v2.0.0 && git clone -q --bare . /tmp/repo/local-git-pkg.git
  (git daemon --base-path=/tmp/repo --export-all --reuseaddr --listen=127.0.0.1 /tmp/repo &) && sleep 1
  cd /tmp && npx --yes pnpm@VERSION -C /w install --lockfile-only --ignore-scripts
  ```
- **nodeps**: `{"name":"nodeps-sample","version":"1.0.0"}` (pnpm 7 writes no lockfile for it).
- **env**: `{"name":"pm-sample","version":"1.0.0","packageManager":"pnpm@12.23.0","devEngines":{"packageManager":{"name":"pnpm","version":"^12","onFail":"download"}},"dependencies":{"ms":"2.1.3"}}`. A project that pins its pnpm: pnpm 11 and later put an env lockfile (pnpm itself) before the project's own, as a first YAML document.
- **named-registry**: `{"name":"named-sample","version":"1.0.0","dependencies":{"ms":"work:2.1.3","is-number":"npmjs:7.0.0","chalk":"5.6.2"}}`, with `pnpm-workspace.yaml` of `namedRegistries: {work: https://registry.yarnpkg.com/}`. pnpm keys ms as `ms@work:2.1.3`; the mirror's archive address is on registry.npmjs.org.
- **runtime-jsr**: `{"name":"rt-sample","version":"1.0.0","devEngines":{"runtime":{"name":"node","version":"22.21.1","onFail":"download"}},"dependencies":{"@std/path":"jsr:1.0.8","ms":"2.1.3"}}`. Node.js as a runtime (a resolution written as a block, not a registry), and a package from JSR (npm.jsr.io).
- **format 13**: the same projects with `lockfile: {format: v13}` added to `pnpm-workspace.yaml` (made if there was none), which makes pnpm 12 write its experimental format 13. Skim refuses that format and does not read it (pnpm has changed it without changing its number); these files are kept so the tests can check that every real one is refused.

| File | lockfileVersion | Project | pnpm | Command |
|---|---|---|---|---|
| v5.3-express.yaml | 5.3 | express | 6.35.1 | A, IMAGE `node:16-alpine` (pnpm 6 fails on Node 22 with ERR_INVALID_THIS) |
| v5.4-express.yaml | 5.4 | express | 7.33.5 | A |
| v5.4-peers.yaml | 5.4 | peers | 7.33.5 | B |
| v5.4-workspace.yaml | 5.4 | workspace | 7.33.5 | A |
| v5.4-alias.yaml | 5.4 | alias | 7.33.5 | A |
| v5.4-github.yaml | 5.4 | github | 7.33.5 | A |
| v5.4-git.yaml | 5.4 | git | 7.33.5 | the git commands above |
| v6-express.yaml | 6.0 | express | 8.15.9 | A |
| v6-peers.yaml | 6.0 | peers | 8.15.9 | B |
| v6-workspace.yaml | 6.0 | workspace | 8.15.9 | A |
| v6-alias.yaml | 6.0 | alias | 8.15.9 | A |
| v6-github.yaml | 6.0 | github | 8.15.9 | A |
| v6-git.yaml | 6.0 | git | 8.15.9 | the git commands above |
| v6-nodeps.yaml | 6.0 | nodeps | 8.15.9 | B |
| v9-express.yaml | 9.0 | express | 9.15.9 | A |
| v9-peers.yaml | 9.0 | peers | 9.15.9 | B |
| v9-workspace.yaml | 9.0 | workspace | 9.15.9 | A |
| v9-alias.yaml | 9.0 | alias | 9.15.9 | A |
| v9-github.yaml | 9.0 | github | 9.15.9 | A |
| v9-git.yaml | 9.0 | git | 9.15.9 | the git commands above |
| v9-pnpm12-github.yaml | 9.0 | github | 12.23.0 | A |
| v9-pnpm12-env.yaml | 9.0, after an env lockfile | env | 12.23.0 | B |
| v9-pnpm12-named-registry.yaml | 9.0 | named-registry | 12.23.0 | B |
| v9-pnpm12-runtime-jsr.yaml | 9.0 | runtime-jsr | 12.23.0 | B |
| v9-pnpm12-nodeps.yaml | 9.0 | nodeps | 12.23.0 | B |
| v13-express.yaml | 13.0 | express, format 13 | 12.23.0 | B |
| v13-peers.yaml | 13.0 | peers, format 13 | 12.23.0 | B |
| v13-workspace.yaml | 13.0 | workspace, format 13 | 12.23.0 | B |
| v13-alias.yaml | 13.0 | alias, format 13 | 12.23.0 | B |
| v13-github.yaml | 13.0 | github, format 13 | 12.23.0 | B |
| v13-env.yaml | 13.0, after an env lockfile in 9.0 | env, format 13 | 12.23.0 | B |

Not kept, because they were the same bytes as a file kept: express, workspace, alias and git
from pnpm 12 are byte for byte those from pnpm 9; express from pnpm 10.34.9 and 11.29.0 are
those from pnpm 9 too; github from pnpm 10 and 11 is that from pnpm 12. The env lockfile of
pnpm 11.29.0 has the same shape as pnpm 12's, pinning `@pnpm/exe` beside `pnpm`.

## Made by hand

- **v9-node-ipc.yaml**: a copy of v9-alias.yaml with `node-ipc` at `10.1.1` added in three
  places: the importer (`node-ipc: {specifier: 10.1.1, version: 10.1.1}`), packages
  (`node-ipc@10.1.1` with a resolution whose integrity is a placeholder,
  `sha512-HandEditedPlaceholder...`), and snapshots. Nothing was resolved or downloaded; no
  real integrity of that version was looked up.
- **v5.4-private-registry.yaml**: a copy of v5.4-alias.yaml in which two resolutions got a
  `tarball:` on a private registry: `/@types/ms/0.7.34` at
  `https://npm.corp.example:8443/api/npm/@types/ms/-/ms-0.7.34.tgz` and `/ms/2.1.3` at
  `https://npm.corp.example/ms/-/ms-2.1.3.tgz`. lodash was left on the public registry.

## The package lists in the tests

The tests check the exact packages of each sample. The lists of the express and peers projects
(the same in every version of the format, except that pnpm 7 installs no optional peer that
nothing asked for: three fewer in v5.4-peers.yaml) and of the env lockfile were made from the
version 9.0 files with sed, not with the reader:

```
sed -n '/^packages:/,/^snapshots:/p' v9-express.yaml | grep -E "^  [^ ]" | sed -E "s/^  '?//; s/'?:$//" | LC_ALL=C sort
```

and checked against the 5.x and 6.0 files the same way (each with its own key shape).
