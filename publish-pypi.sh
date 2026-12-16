#!/bin/sh
# Uploads the Python package (python/, mycontact-monster-business) to PyPI, for maintainers:
#
#   sh publish-pypi.sh            (sh publish-pypi.sh --test: to test.pypi.org)
#
# The PyPI API token (pypi.org → Account settings → API tokens; starts with "pypi-") comes from $MONSTER_PYPI_TOKEN or
# else from the file ~/.config/mycontact.monster/pypi-token (just the token, mode 600). Builds in a temporary venv,
# runs the tests and `twine check` first. PyPI never accepts the same version twice: raise it in pyproject.toml and
# src/monster_business/__init__.py.
#
# The build tools are pinned (security review 2026-12-15, M10): raise BUILD_TOOLS here and hatchling in pyproject.toml
# on purpose, after a look at their release notes. The token is taken out of the environment before pip, the tests and
# the build run, and handed to twine only.
set -eu
BUILD_TOOLS="build==1.6.1 twine==7.0.0 hatchling==1.33.0 cryptography==51.0.1"
cd "$(dirname "$0")/python"
REPO=pypi
[ "${1:-}" = "--test" ] && REPO=testpypi
FILE=${MONSTER_PYPI_TOKEN_FILE:-$HOME/.config/mycontact.monster/pypi-token}
if [ -z "${MONSTER_PYPI_TOKEN:-}" ]; then
  [ -f "$FILE" ] || { echo "no token: set MONSTER_PYPI_TOKEN or put it into $FILE" >&2; exit 2; }
  case "$(stat -c %a "$FILE")" in 600|400) ;; *) echo "$FILE must be readable by you only (chmod 600)" >&2; exit 2;; esac
  MONSTER_PYPI_TOKEN=$(tr -d ' \r\n' < "$FILE")
fi
case "$MONSTER_PYPI_TOKEN" in pypi-*) ;; *) echo "the token must start with pypi-" >&2; exit 2;; esac
TOKEN=$MONSTER_PYPI_TOKEN
unset MONSTER_PYPI_TOKEN # not inherited by pip, the tests or the build
VENV=$(mktemp -d)
trap 'rm -rf "$VENV" dist build' EXIT
python3 -m venv "$VENV"
# shellcheck disable=SC2086
"$VENV/bin/pip" -q install --disable-pip-version-check --only-binary :all: $BUILD_TOOLS
PYTHONPATH=src "$VENV/bin/python" -m unittest discover -s tests >/dev/null 2>&1 || { echo "tests failed" >&2; exit 1; }
rm -rf dist build
# --no-isolation: the build uses the pinned hatchling of this venv, not whatever is newest that day
"$VENV/bin/python" -m build -q --no-isolation --outdir dist .
"$VENV/bin/twine" check --strict dist/*
TWINE_USERNAME=__token__ TWINE_PASSWORD=$TOKEN "$VENV/bin/twine" upload --non-interactive -r "$REPO" dist/*
