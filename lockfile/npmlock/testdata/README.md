# Samples for npmlock

Every file here but two was written by the real npm, and the two others are copies of one of
those edited by hand, as said below. They were made on 2026-11-26.

## The tool

One image, already on the host: `node:26.13.1-slim`
(`node@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5`), which has
Node 26.13.1 and npm 11.20.0. That one npm writes all three versions of the lockfile, chosen
with `--lockfile-version`.

Each sample was made in an empty folder of its own under `testdata/work/` (deleted after), with:

```
docker run --rm --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD":/w -w /w -e HOME=/tmp \
  node:26.13.1-slim sh -c 'COMMANDS'
```

and only its `package-lock.json` kept, under the name below. Every `npm install` had
`--package-lock-only --ignore-scripts`: npm fetched metadata and wrote the lockfile, and
installed and ran nothing. `V` is 1, 2 or 3.

## Written by npm

| Files | COMMANDS |
| --- | --- |
| `v1-express.json`, `v2-express.json`, `v3-express.json` | `npm init -y >/dev/null && npm install --package-lock-only --ignore-scripts --lockfile-version=V express@4 @types/node@20 chalk@5 left-pad@1.3.0` |
| `v1-alias.json`, `v2-alias.json`, `v3-alias.json` | `npm init -y >/dev/null && npm install --package-lock-only --ignore-scripts --lockfile-version=V my-alias@npm:lodash@4.17.21 react-dom@18.3.1 && npm install --package-lock-only --ignore-scripts --lockfile-version=V --save-dev is-number@7.0.0 && npm install --package-lock-only --ignore-scripts --lockfile-version=V --save-optional left-pad@1.3.0` |
| `v1-git.json`, `v2-git.json`, `v3-git.json` | `npm init -y >/dev/null && npm install --package-lock-only --ignore-scripts --lockfile-version=V github:jonschlinkert/is-odd#a80ee0d831a8ee69f1fad5b4673491847975eb26` |
| `v1-workspaces.json`, `v2-workspaces.json`, `v3-workspaces.json` | `npm install --package-lock-only --ignore-scripts --lockfile-version=V`, in the workspace project below |

What each shows:

- **express**: a real tree of 72 packages, a scoped one (`@types/node`), and one name at two
  versions (`ms` 2.0.0 at the top, `ms` 2.1.3 inside `send`). Version 2 has the same packages
  twice, in `packages` and in `dependencies`.
- **alias**: lodash installed under the name `my-alias` (version 3 and 2 write
  `"name": "lodash"` on `node_modules/my-alias`; version 1 writes `"version": "npm:lodash@4.17.21"`),
  a dev dependency (`is-number`), an optional one (`left-pad`) and a peer one (`react`, for
  `react-dom`).
- **git**: `is-odd` from GitHub at one commit (version 3 and 2 give it a `git+ssh://` address in
  `resolved`; version 1 writes that address in place of its version), and its dependency
  `is-number` from the registry. The commit is named in full so that npm takes the archive from
  GitHub without running git, and is-odd has no install or prepare script.
- **workspaces**: a project with `"workspaces": ["packages/*"]` and two members,
  `skim-sample-a` (depends on `skim-sample-b` and `left-pad@1.3.0`) and `skim-sample-b`
  (depends on `is-number@7.0.0`). Version 3 and 2 write each member as a folder key
  (`packages/a`) and a link (`node_modules/skim-sample-a`, `"link": true`); version 1 writes
  `"version": "file:packages/a"`.

The workspace project was these three files:

```
package.json             {"name": "skim-sample-root", "version": "1.0.0", "private": true, "workspaces": ["packages/*"]}
packages/a/package.json  {"name": "skim-sample-a", "version": "1.0.0", "dependencies": {"skim-sample-b": "^1.0.0", "left-pad": "1.3.0"}}
packages/b/package.json  {"name": "skim-sample-b", "version": "1.0.0", "dependencies": {"is-number": "7.0.0"}}
```

## Edited by hand

No known-compromised version was ever resolved or fetched: these were made by editing copies.

- `v3-node-ipc.json`: a copy of `v3-express.json` with the `left-pad` entry made into
  `node-ipc` at `10.1.1`. Changed: the key `node_modules/left-pad` to `node_modules/node-ipc`,
  its `version` to `10.1.1`, its `resolved` to
  `https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz`, and the project's own
  `"left-pad": "^1.3.0"` to `"node-ipc": "10.1.1"`. The entry's other fields (`integrity`,
  `deprecated`, `license`) are still left-pad's, and the key is no longer in sorted order.
- `v2-private-registry.json`: a copy of `v2-express.json` in which `@types/node` and
  `undici-types` come from a private registry. Changed: the host in their `resolved`, from
  `registry.npmjs.org` to `npm.internal.example`, in both `packages` and `dependencies` (four
  lines).
