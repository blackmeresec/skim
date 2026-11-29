# testdata for yarnlock

Every `.lock` file here is a `yarn.lock`, renamed for what it holds. The real ones were made
on 2026-11-26 by the real yarn, each in a throwaway container (`docker run --rm`) with scripts
turned off, in a folder that held only the `package.json` given below (and, where said, two
tiny folders of local packages). Only the `yarn.lock` was kept; `node_modules`, `.yarn` and
`.pnp.*` were deleted with the folder. Nothing from any package was run.

The three files at the end were edited by hand, from copies of real ones, as said there.

## Classic: yarn 1.22.22

Image `node:22-alpine`, command:

```
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w \
  -e HOME=/tmp -e YARN_CACHE_FOLDER=/tmp/y node:22-alpine \
  sh -c 'npx --yes yarn@1.22.22 install --ignore-scripts --non-interactive --no-progress'
```

Yarn 1 has no mode that writes only the lockfile: it fetched the archives into the
container's own scratch, and ran nothing (`--ignore-scripts`).

| File | `dependencies` in package.json |
| --- | --- |
| `classic-express.lock` | `"express": "^4", "chalk": "^5", "@types/node": "^20"` |
| `classic-alias.lock` | `"my-alias": "npm:lodash@4.17.21", "ms": "^2"` |
| `classic-git.lock` | `"is-number": "github:jonschlinkert/is-number#7.0.0", "is-odd": "git+https://github.com/jonschlinkert/is-odd.git#3.0.1"` |
| `classic-workspaces.lock` | root: `"private": true, "workspaces": ["packages/*"]`, `"ms": "^2"`; `packages/a` (`@sample/a`): `"@sample/b": "1.0.0", "debug": "^4"`; `packages/b` (`@sample/b`): `"ms": "2.1.2"` |
| `classic-local.lock` | `"local-file": "file:./local-file", "local-link": "link:./local-link", "ms-tarball": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", "debug": "^4"`, with `local-file/` and `local-link/` each holding only a `package.json` of a name and a version |

For `classic-git.lock` yarn needs git, so the same container also had
`--cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID` and
ran `apk add --no-cache git` before yarn. Neither is-number 7.0.0 nor is-odd 3.0.1 has a
`prepare`, `prepack` or `postpack` script (checked with `npm view <name>@<version> scripts`
first), so packing them from git runs nothing of theirs.

Yarn 1 does not write workspace members into `yarn.lock` at all: `classic-workspaces.lock`
holds only the packages they depend on.

## Berry: yarn 2 and later

The newest yarn there is, 4.19.0 (`@yarnpkg/cli-dist@latest` on that day), in image
`node:22-alpine`, with the command from the spec:

```
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w \
  -e HOME=/tmp -e YARN_ENABLE_TELEMETRY=0 -e YARN_ENABLE_SCRIPTS=0 node:22-alpine \
  sh -c 'corepack enable --install-directory /tmp/bin 2>/dev/null; npx --yes @yarnpkg/cli-dist@latest install --mode=update-lockfile'
```

All of these are format version 10.

| File | `dependencies` in package.json |
| --- | --- |
| `berry-express.lock` | `"express": "^4", "chalk": "^5", "@types/node": "^20"` |
| `berry-alias.lock` | `"my-alias": "npm:lodash@4.17.21", "ms": "^2"` |
| `berry-git.lock` | the same two git dependencies as `classic-git.lock` |
| `berry-workspaces.lock` | as `classic-workspaces.lock`, but `@sample/a` depends on `"@sample/b": "workspace:^"` |
| `berry-local.lock` | as `classic-local.lock`, and `"local-portal": "portal:./local-portal"` with its folder |
| `berry-patch.lock` | `devDependencies`: `"typescript": "^5", "resolve": "^1"`; yarn applies patches of its own to both, which gives the two `patch:` entries |

`berry-git.lock` was made like the others, and also with git installed as for
`classic-git.lock`, `-e npm_config_ignore_scripts=true`, and a `.yarnrc.yml` in the project
holding the one setting yarn 4.19 needs before it fetches from git at all:

```
approvedGitRepositories:
  - "https://github.com/jonschlinkert/**"
```

### One sample for every older berry format version

The same `package.json` as `berry-express.lock`, with the same command and
`@yarnpkg/cli-dist@<release>` in place of `@latest`:

| File | Format version | Yarn release | Image | Notes |
| --- | --- | --- | --- | --- |
| `berry-express-v4.lock` | 4 | 2.4.2 | `node:22-alpine` | yarn 2 has no `--mode=update-lockfile`; plain `install`, scripts off by `YARN_ENABLE_SCRIPTS=0` |
| `berry-express-v5.lock` | 5 | 3.1.1 | `node:16-alpine` | yarn 3.0 and 3.1 fail on Node 22 while fetching |
| `berry-express-v6.lock` | 6 | 3.8.7 | `node:22-alpine` | |
| `berry-express-v7.lock` | 7 | 4.0.0-rc.35 | `node:22-alpine` | |
| `berry-express-v8.lock` | 8 | 4.12.0 | `node:22-alpine` | |
| `berry-express-v9.lock` | 9 | 4.14.0 | `node:22-alpine` | |

Every one of them, and `berry-express.lock`, resolved the same packages and wrote each entry's
header on the same line, so one list in the tests checks them all. Yarn 3.0.2 also writes
version 4, 3.2.4 version 6, and 4.0.0-rc.53 and 4.0.0 version 8: those were made too, matched
the samples above, and were not kept.

## Edited by hand

| File | Copy of | What was changed |
| --- | --- | --- |
| `classic-node-ipc.lock` | `classic-alias.lock` | The `ms@^2` entry replaced by `node-ipc@^10.1.0`, version `10.1.1`, resolved `https://registry.yarnpkg.com/node-ipc/-/node-ipc-10.1.1.tgz`, and moved after `my-alias` where yarn's order puts it. It has no `#hash` and no `integrity` line: node-ipc 10.1.1 is a known compromise and was never fetched, so there is no true hash to write. |
| `berry-node-ipc.lock` | `berry-alias.lock` | The `ms@npm:^2` entry replaced by `node-ipc@npm:^10.1.0`, version `10.1.1`, resolution `node-ipc@npm:10.1.1`, with no `checksum` line, for the same reason; the project's own entry depends on it in place of ms. |
| `classic-private.lock` | `classic-workspaces.lock` | `debug`'s resolved moved to `https://artifactory.example.com/artifactory/api/npm/npm-remote/debug/-/debug-4.4.3.tgz#...`, and `ms@2.1.2`'s to `https://ci:secret@registry.example.org:4873/ms/-/ms-2.1.2.tgz#...` (with a name and a password, which Skim must not keep). `ms@^2` stays on the public registry. |
