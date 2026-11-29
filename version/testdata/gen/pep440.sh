#!/bin/sh
# Makes pep440.tsv. It runs inside a throwaway python:3.13-alpine container, never on the host:
# see ../README.md for the one command that starts it. The file goes to standard output and a
# summary to standard error.
set -eu
# The reference itself, in a venv in the container's own scratch, as a wheel only: nothing of it
# is built or run at install.
python -m venv /tmp/ref
/tmp/ref/bin/pip install --quiet --disable-pip-version-check --no-cache-dir --only-binary=:all: packaging==26.4 >&2
exec /tmp/ref/bin/python /gen/pep440.py
