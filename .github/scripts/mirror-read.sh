#!/usr/bin/env bash
# Retry only missing registry objects. An optional tag may be absent before a copy.
mirror_read() (
  local mode="$1" out reason attempt rc
  shift
  # Bash 3.2 drops function locals before the subshell's EXIT trap runs.
  mirror_stderr="$(mktemp)" || exit 1
  trap 'rm -f "$mirror_stderr"' EXIT
  for attempt in 1 2 3 4; do
    if out="$("$@" 2>"$mirror_stderr")"; then
      cat "$mirror_stderr" >&2
      printf '%s\n' "$out"
      exit 0
    else
      rc=$?
    fi
    # A warning about a previous request must not mask the final error.
    reason="$(tail -n 1 "$mirror_stderr")"
    case "$reason" in
      *MANIFEST_UNKNOWN*|*NAME_UNKNOWN*|*"404 Not Found"*|*"status code 404"*)
        if [ "$mode" = optional ]; then exit 0; fi ;;
      *"no signatures found")
        if [ "$mode" != signature ]; then cat "$mirror_stderr" >&2; exit "$rc"; fi ;;
      *) cat "$mirror_stderr" >&2; exit "$rc" ;;
    esac
    cat "$mirror_stderr" >&2
    if [ "$attempt" -eq 4 ]; then exit "$rc"; fi
    sleep 2
  done
)
