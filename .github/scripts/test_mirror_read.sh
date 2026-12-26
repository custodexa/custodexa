#!/usr/bin/env bash
# Exercise the copy and verification paths without contacting a registry.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/mirror-read.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work/temp files"
mkdir "$TMPDIR"
export PATH="$work:$PATH" work
export digest
digest="sha256:$(printf '%064d' 1)"
export CRANE=crane
cat > "$work/crane" <<'FAKE'
#!/usr/bin/env bash
set -eu
if [ "$1" = copy ]; then
  touch "$work/copied"
  exit 0
fi
if [ "$1" = digest ] && [ ! -f "$work/copied" ]; then
  if [[ "$2" = *@* ]]; then
    echo "warning: 404 Not Found" >&2
    echo "$digest"
    exit 0
  fi
  echo "MANIFEST_UNKNOWN" >&2
  exit 1
fi
echo "$1" >> "$work/calls"
echo "warning: 404 Not Found" >&2
case "$scenario" in
  once) [ "$(wc -l < "$work/calls")" -gt 1 ] || exit 1 ;;
  missing) exit 1 ;;
  signing)
    if [ "$(wc -l < "$work/calls")" -eq 1 ]; then
      echo "Error: no signatures found" >&2
      exit 10
    fi ;;
  unsigned) echo "Error: no signatures found" >&2; exit 10 ;;
  denied) echo "Error: permission denied" >&2; exit 1 ;;
  mismatch) echo "sha256:wrong"; exit 0 ;;
esac
echo "$digest"
FAKE
ln -s crane "$work/cosign"
printf '#!/bin/sh\nexit 0\n' > "$work/sleep"
chmod +x "$work/crane" "$work/sleep"

check() {
  local tool="$1" expected="$3" calls="$4" rc=0
  export scenario="$2"
  rm -f "$work/copied"
  : > "$work/calls"
  if [ "$tool" = crane ]; then
    bash "$here/mirror-image.sh" a/b c/d "$digest" 1.2.3 >"$work/out" 2>"$work/err" || rc=$?
  else
    mirror_read signature cosign verify c/d:1.2.3 >"$work/out" 2>"$work/err" || rc=$?
  fi
  if [ "$rc" -ne "$expected" ] || [ "$(wc -l < "$work/calls")" -ne "$calls" ] ||
     grep -q warning "$work/out" || grep -q 'unbound variable' "$work/err" ||
     [ -n "$(ls -A "$TMPDIR")" ]; then
    cat "$work/out" "$work/err" >&2
    echo "FAIL $tool $scenario (exit $rc)" >&2
    exit 1
  fi
  echo "PASS $tool $scenario"
}
for tool in crane cosign; do
  check "$tool" once 0 2
  check "$tool" missing 1 4
  check "$tool" denied 1 1
  check "$tool" warning 0 1
done
check crane mismatch 1 1
check cosign signing 0 2
check cosign unsigned 10 4
