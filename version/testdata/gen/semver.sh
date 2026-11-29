#!/bin/sh
# Makes semver.tsv. It runs inside a throwaway node:22-alpine container, never on the host:
# see ../README.md for the one command that starts it. The file goes to standard output and a
# summary to standard error.
set -eu
mkdir /tmp/ref
cd /tmp/ref
# The reference itself, into the container's own scratch. It has no dependencies and no
# install scripts; --ignore-scripts makes sure nothing of it runs at install.
npm install --ignore-scripts --no-audit --no-fund --no-save --silent semver@7.8.6 >&2
NODE_PATH=/tmp/ref/node_modules exec node /gen/semver.js
