#!/bin/sh
# Uploads the Python package (python/, mycontact-monster-business) to PyPI, for maintainers:
#
#   sh publish-pypi.sh            (sh publish-pypi.sh --test: to test.pypi.org)
#
# The PyPI API token (pypi.org → Account settings → API tokens; starts with "pypi-") comes from $MONSTER_PYPI_TOKEN or
# else from the file ~/.config/mycontact.monster/pypi-token (just the token, mode 600). Builds in a temporary venv,
# runs the tests and `twine check` first. PyPI never accepts the same version twice: raise it in pyproject.toml and
# src/monster_business/__init__.py.
set -eu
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
VENV=$(mktemp -d)
trap 'rm -rf "$VENV" dist build' EXIT
python3 -m venv "$VENV"
"$VENV/bin/pip" -q install --disable-pip-version-check build twine "cryptography>=46"
PYTHONPATH=src "$VENV/bin/python" -m unittest discover -s tests >/dev/null 2>&1 || { echo "tests failed" >&2; exit 1; }
rm -rf dist build
"$VENV/bin/python" -m build -q --outdir dist .
"$VENV/bin/twine" check --strict dist/*
TWINE_USERNAME=__token__ TWINE_PASSWORD=$MONSTER_PYPI_TOKEN "$VENV/bin/twine" upload --non-interactive -r "$REPO" dist/*
