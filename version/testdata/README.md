# Reference vectors for `version`

`semver.tsv` and `pep440.tsv` hold pairs of version strings, each pair with what the reference
implementation of its ecosystem says of it: node-semver for npm, Python's `packaging` for PyPI.
`../reference_test.go` (`TestAgainstReference`) holds `Compare` and `Canon` to every line.
Nothing in either file was decided by hand or by this package: a script asked the reference.

## The files

The first line names the columns. After it there is one pair a line, with fields separated by a
tab. Each field is written as the inside of a Go string literal: `\\`, `\"`, `\t`, `\n` and `\r`
for themselves, `\xHH` for any other control character, and `\uHHHH` or `\UHHHHHHHH` for
anything beyond ASCII. The files are plain ASCII, and the test reads each field with
`strconv.Unquote`.

`semver.tsv`: `a`, `b`, `result`.

- `result` is `-1`, `0` or `1` from `semver.compare(a, b)` (node-semver 7.8.6) when both are
  Semantic Versioning, and `invalid` when either is not.
- What is Semantic Versioning is decided by the regular expression semver.org itself suggests
  ("Is there a suggested regular expression (RegEx) to check a SemVer string?", the version
  with numbered capture groups), copied unchanged into `gen/semver.js`. It is not decided by
  `semver.valid`, because node-semver's strict parser also reads a leading `v` and trims white
  space around a version (`version.trim().match(...)`, with `v?` at the start of its pattern),
  and Semantic Versioning allows neither.

`pep440.tsv`: `a`, `b`, `result`, `canon_a`, `canon_b`.

- `result` is `-1`, `0` or `1` from comparing `packaging.version.Version(a)` with `Version(b)`
  (packaging 26.4), and `invalid` when either raises `InvalidVersion`.
- `canon_a` and `canon_b` are `packaging.utils.canonicalize_version` of `a` and of `b`, which
  leaves out the zeros at the end of the release; empty for a string that is not a version.
  The script checked that packaging agrees with itself: two versions compare equal exactly when
  their canonical forms are one string. It did, on every pair.

## Where the pairs come from

Both files mix two sources.

1. **Real version histories.** Every version a dozen well-used packages published before
   2026-11-26T00:00:00Z, read from the registries' own metadata inside the container. Nothing
   is installed or downloaded but that JSON.
   - npm (`https://registry.npmjs.org/<name>`, the publication times in its `time` field):
     react 3023 versions, typescript 3895, webpack 893, lodash 117, @babel/core 238, next 4051,
     node-ipc 76, ua-parser-js 94, colors 26, event-stream 84, express 290, semver 122. All
     12 909 are Semantic Versioning. Each package's versions are sorted in node-semver's order
     and every version is paired with the next one up (12 549 pairs: a pair such as `1.0.0`
     and `1.0.1` that another package already gave is written once), and 400 pairs are drawn
     across packages.
   - PyPI (`https://pypi.org/pypi/<name>/json`, the earliest upload time of each release's
     files; a release with no files left cannot be dated and is kept): requests 163, numpy 153,
     django 448, setuptools 628, pip 161, pytz 126, mistralai 119, tensorflow 140,
     cryptography 160, pytest 193, sqlalchemy 344, pyyaml 41. 45 of pytz's (`2004d`, `2005i`
     and the like) are not PEP 440. Each package's valid versions are paired with the next one
     up (2197 pairs, again each written once), each invalid one with a valid one of its
     package (45), a quarter of the valid ones with the same version spelt another way (688),
     and 399 pairs are drawn across packages.
   - `ctx`, which the spec names, is gone from PyPI since its compromise: its metadata answers
     HTTP 404, so its history cannot be read from there. Its versions are in
     `../version_test.go`. pytest, sqlalchemy and pyyaml make up the dozen.
2. **A grammar.** Versions made up from each specification, with near misses that are not
   versions.
   - npm: release numbers from 0 to 2^53 - 1 with the boundaries where an order by text and an
     order by value part; pre-release identifiers that are numbers, words, words in either
     case, words that start with digits, hyphens; build metadata. Pairs of a version and a
     close variant of it that changes one rule at a time (1792), neighbours in order (395),
     random pairs (400), 99 hand-written near misses (198 pairs: a leading `v` or `=`, leading
     zeros, missing and extra parts, empty identifiers, characters outside `[0-9A-Za-z-]`,
     digits that are not ASCII, ranges, tags, control characters), white space around a
     version (60), one character added, taken away or changed (798), and versions of 100 to
     256 characters (24).
   - PyPI: epochs, releases of one to five numbers with leading and trailing zeros and numbers
     of up to 34 digits, pre, post and development releases in every spelling PEP 440 allows
     (`a`/`alpha`, `b`/`beta`, `rc`/`c`/`pre`/`preview`, `post`/`rev`/`r`, the implicit
     `-N` post release, a left-out number, every separator, either case), local versions, a
     leading `v`, white space around. Pairs of a version and a close variant (1800), one
     version spelt two ways (698), neighbours in order (398), random pairs (400), 113
     hand-written near misses (226 pairs), white space around a version (72), one character
     changed (798), and versions of 100 to 300 characters (21).

npm: 16 616 pairs (7695 `-1`, 536 `0`, 7687 `1`, 698 `invalid`), 682 kB. PyPI: 7742 pairs
(2610 `-1`, 1795 `0`, 2601 `1`, 736 `invalid`), 456 kB.

## How they were made

Each file is made by one throwaway container, from the root of the repository. The container
needs the network: it installs the reference into its own scratch and reads the registries.
Nothing is written on the host but the file the command's output is sent to.

```
docker run --rm -v "$PWD/version/testdata/gen:/gen:ro" \
  node@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a \
  sh /gen/semver.sh > version/testdata/semver.tsv

docker run --rm -v "$PWD/version/testdata/gen:/gen:ro" \
  python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e \
  sh /gen/pep440.sh > version/testdata/pep440.tsv
```

- The images are `node:22-alpine` (node v22.23.5) and `python:3.13-alpine` (Python 3.13.18),
  by digest.
- `gen/semver.sh` runs `npm install --ignore-scripts semver@7.8.6` in `/tmp/ref`, then
  `gen/semver.js`. `gen/pep440.sh` makes a venv in `/tmp/ref`, runs
  `pip install --only-binary=:all: packaging==26.4` in it, then `gen/pep440.py`. Each prints
  its file on standard output and a summary (packages, counts) on standard error.
- The seed is `20261126`. `semver.js` draws from mulberry32; `pep440.py` uses only
  `random.Random(20261126).random()`, whose sequence Python promises not to change. The
  grammar's pairs are made before the registry is read, so they are the same whatever the
  registries hold. The registry's pairs stay the same as long as no version published before
  the cutoff is taken down. Both commands were run twice on 2026-11-26 and gave the same bytes.

## What is left out, and why

- **What node-semver cannot decide.** It refuses a version over 256 characters and a release
  number above 2^53 - 1, and it compares a pre-release number above 2^53 - 1 as a floating
  point number, so that two different ones can come out equal. A pair with such a version in
  it is not written (the script counts them; there were none in this run, because the grammar
  stops at 2^53 - 1 and 256 characters). Larger npm numbers are tested only by
  `../version_test.go`.
- **Strings that are not valid UTF-8**, and lone surrogates: neither a JavaScript nor a Python
  string holds them, so no reference can say anything of them.
- **PyPI numbers of more than 4300 digits**: Python's `int` then raises `ValueError` rather
  than `InvalidVersion`. The grammar's numbers have at most 34 digits.
- **`Canon` on npm**: there a version is exactly its characters and node-semver defines no
  canonical form to hold it to. On PyPI `Canon` is checked for every valid string in the
  file; for an invalid one the reference gives no canonical form.
