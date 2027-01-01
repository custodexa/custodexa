#!/usr/bin/env bats
# Threat (A): the system is sealed and stop, upgrade or rollback cannot confirm that the audit records
# were written, but the screen does not say why, gives a way out that does not work for that cause, or
# prints a command other than the one this run was given. The two causes and their ways out:
#   log     the backend log cannot be read        stop, rollback: unseal, run it again
#                                                 upgrade: change the Docker logging settings first; an
#                                                 unseal alone only moves the failure to step 5, after
#                                                 the services were stopped
#   again   unsealed earlier, then sealed again   all three: unseal, run it again
#   other   the seal state cannot be read         the screens that do not name a cause
# snapshots/drain-cause.<lang>.txt has the approved screens, one section for each command and cause.

load helper
load install_host
load backup_host
load upgrade_host
load rollback_host

setup() { host_workdir; }

CAUSES="log again other"

# cause_hook: a running backend that is sealed and has no metric. What the files in $DB change:
#   cause.again   the log can be read and has an unseal since the container started
#   cause.other   the seal state is refused
#   cause.open    unsealed, the audit queue is empty
cause_hook() {
  # shellcheck disable=SC2016 # expanded by the hook
  hook_before '
# The stop command names no service: all of them stop.
case " $* " in *" compose "*" stop ") echo "stop all" >>"$DB/events"; : >"$DB/running"; exit 0 ;; esac
case "$1 ${*: -1}" in
  "exec /metrics")
    [ -e "$DB/cause.open" ] || exit 1
    printf "  HTTP/1.1 200 OK\n" >&2; echo "custodexa_audit_queue_depth 0"; exit 0 ;;
  "exec /api/v1/seal/status")
    [ ! -e "$DB/cause.other" ] || { printf "  HTTP/1.1 403 X\n" >&2; exit 1; }
    printf "  HTTP/1.1 200 OK\n" >&2; echo "{\"initialization_required\":false,\"state\":\"sealed\"}"; exit 0 ;;
  "logs "*)
    [ -e "$DB/cause.again" ] || { echo "Error response from daemon: configured logging driver does not support reading" >&2; exit 1; }
    echo "2026/09/30 02:20:09 [Seal] 已解封並換上完整路由（generation=1）" >&2 ;;
esac'
}

# cause <log|again|other|open>: what the backend answers from now on. open keeps the log as it is.
cause() {
  [ "$1" = open ] || rm -f "$DB"/cause.*
  touch "$DB/cause.$1"
}

# screen <section> <lang> [first line]: the screen, from the first line that has the text on, is the
# approved one.
screen() {
  local want
  want=$(awk -v k="#### $1" '/^#### / { on = ($0 == k); next } on' "$TESTS_DIR/snapshots/drain-cause.$2.txt")
  [ -n "$want" ] || { echo "no section $1 in drain-cause.$2.txt"; return 1; }
  diff <(printf '%s\n' "$output" | sed "s#$ROOT#/opt/custodexa#g" | awk -v m="${3:-}" 'm == "" || index($0, m) { on = 1 } on') \
    <(printf '%s\n' "$want") || { echo "$1 $2 differs"; return 1; }
}

no_stop() { ! grep -q '^stop' "$DB/events"; }

stop_run() { run bash "$ROOT/custodexa.sh" stop --yes --lang "$1" </dev/null; }

@test "stop: the cause and the way out, in three languages; after an unseal it stops" {
  local l c
  rb_cached ready ui 1.16.1
  cause_hook
  for l in en zh-TW ja; do
    for c in $CAUSES; do
      cause "$c"
      stop_run "$l"
      [ "$status" -eq 1 ] || { echo "$c: $output"; return 1; }
      screen "stop-$c" "$l" || return 1
    done
  done
  no_stop || { cat "$DB/events"; return 1; }
  for c in log again; do
    cause "$c"
    cause open
    printf '%s\n' postgres guacd backend frontend >"$DB/running"
    printf 'true 0001-01-01T00:00:00Z\n' >"$UP/running"
    : >"$DB/events"
    stop_run en
    [ "$status" -eq 0 ] && ! no_stop || { echo "$c: $output"; return 1; }
  done
}

# The guide's way for a system that cannot be unsealed ("When the backend log cannot be read").
@test "stop: with the backend container stopped by hand, it stops the rest" {
  rb_cached ready ui 1.16.1
  cause_hook
  cause log
  sed -i '/^backend$/d' "$DB/running"
  printf 'false 2026-09-30T02:16:13Z\n' >"$UP/running"
  stop_run en
  [ "$status" -eq 0 ] && ! no_stop || { echo "$output"; return 1; }
}

upgrade_run() {
  clock 0 3 0 41 0 4 0 11
  run bash "$ROOT/releases/1.13.2/custodexa.sh" upgrade --lang "$1" --yes </dev/null
}

@test "upgrade: the cause and the way out, in three languages, before anything is stopped" {
  local l c
  upgraded_host ui
  cause_hook
  for l in en zh-TW ja; do
    for c in $CAUSES; do
      cause "$c"
      upgrade_run "$l"
      [ "$status" -eq 1 ] || { echo "$c: $output"; return 1; }
      screen "upgrade-$c" "$l" ' 1/13 ' || return 1
      ! grep -q $'\tcompose .* stop ' "$FAKE_DOCKER_LOG" || { echo "$c stopped something"; return 1; }
    done
  done
  # Why an unseal is not the way out when the log cannot be read: step 5 needs the log too.
  cause log
  cause open
  upgrade_run en
  [ "$status" -eq 1 ] && [[ $output == *'[ OK ]  4/13'*'[FAIL]  5/13  The backend log could not be read'* ]] || { echo "$output"; return 1; }
  # With a log that can be read, it is.
  cause again
  cause open
  upgrade_run en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
}

@test "rollback: the cause and the way out, in three languages; after an unseal it goes back" {
  local l c
  for l in en zh-TW ja; do
    for c in $CAUSES; do
      RB_LANG=$l rb_cached ready ui 1.16.1
      cause_hook
      cause "$c"
      rb_run "$l" --yes
      [ "$status" -eq 3 ] && [ "$(rb_state last_rollback.result)" = cancelled ] || { echo "$c: $output"; return 1; }
      no_stop || { cat "$DB/events"; return 1; }
      screen "rollback-$c" "$l" '[FAIL]' || return 1
    done
  done
  for c in log again; do
    rb_cached ready ui 1.16.1
    cause_hook
    cause "$c"
    cause open
    rb_run en --yes
    [ "$status" -eq 0 ] && [ "$(rb_state current.version)" = 1.16.1 ] || { echo "$c: $output"; return 1; }
  done
}

# half_back <lang>: a rollback that failed at its last step, then a sealed system.
half_back() {
  RB_LANG=$1 rb_cached ready ui 1.16.1
  touch "$DB/rb.health"
  rb_run "$1" --yes
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  rm "$DB/rb.health"
  cause_hook
  : >"$DB/events"
}

# printed_command: run the first rollback command of the last screen as it is printed, without the sudo.
printed_command() {
  local cmd
  cmd=$(printf '%s\n' "$output" | sed -n 's/^ *sudo \(.* rollback --.*\)$/\1/p' | head -n 1)
  [ -n "$cmd" ] || { echo "no rollback command: $output"; return 1; }
  run bash -c "$cmd --yes" </dev/null
}

# carried_on <resume|revert> <version it ends on>
carried_on() {
  local l c
  for l in en zh-TW ja; do
    for c in $CAUSES; do
      half_back "$l" || return 1
      cause "$c"
      rb_run "$l" "--$1" --yes
      [ "$status" -eq 1 ] && [ "$(rb_state last_rollback.result)" = in_progress ] || { echo "$c: $output"; return 1; }
      no_stop || { cat "$DB/events"; return 1; }
      screen "$1-$c" "$l" '[FAIL]' || return 1
      cause open
      printed_command || return 1
      [ "$status" -eq 0 ] && [ "$(rb_state current.version)" = "$2" ] || { echo "$c: $output"; return 1; }
    done
  done
}

@test "rollback --resume: the cause, and the printed command finishes going back after an unseal" {
  carried_on resume 1.16.1
}

@test "rollback --revert: the cause, and the printed command returns to the newer version after an unseal" {
  carried_on revert 1.16.2
}

@test "rollback --resume of a return to the newer version: prints --resume, which finishes it" {
  local c
  for c in log again; do
    half_back en || return 1
    cause "$c"
    rb_run en --revert --yes
    [ "$status" -eq 1 ] || { echo "$output"; return 1; }
    run bash "$ROOT/releases/1.16.2/custodexa.sh" rollback --resume --lang en </dev/null
    [ "$status" -eq 1 ] || { echo "$output"; return 1; }
    [[ $output == *'run the command below.'*"Finish returning to 1.16.2, the version after the upgrade:"*'/releases/1.16.2/custodexa.sh rollback --resume --lang en'* ]] || { echo "$output"; return 1; }
    [[ $output != *--revert* && $output != *'docker logs'* ]] || { echo "$output"; return 1; }
    cause open
    printed_command || return 1
    [ "$status" -eq 0 ] && [ "$(rb_state current.version)" = 1.16.2 ] || { echo "$output"; return 1; }
  done
}
