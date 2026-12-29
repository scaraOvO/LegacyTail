#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cc -Iinclude -Wall -Wextra -Werror -std=c99 "-DLT_SOCKET=\"$stage/s\"" "-DLT_IDENTITY=\"$stage/i\"" "-DLT_LOCK=\"$stage/l\"" "-DLT_AUTOSTART=\"$stage/a\"" "-DLT_INSECURE=\"$stage/u\"" "-DLT_EXEC=\"$stage/e\"" tests/test_approval.c -o "$stage/test"
"$stage/test"
