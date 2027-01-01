#!/usr/bin/env bats
# Threat (A): an answer that depends on timing. The scripts run with pipefail. A command such as
# `grep -q` ends at the first match; the command before it is then stopped by SIGPIPE, and the
# pipeline counts as failed although the text was found. Whether it happens depends on which process
# runs first, so a check can pass a thousand times and then say the opposite.
# The tests below leave nothing to timing: what is looked for comes first and is followed by more
# than a pipe holds (64 KiB), so a command that stops reading early always fails the one before it.
# Two more things are checked here: no such pipeline is in the scripts a host runs, and a backup
# whose permission summary a restore would refuse is not reported as made.

load helper
load install_host
load backup_host
load upgrade_host
load restore_host
load restore_safety_host

readonly AUTHZ_MIG=20261017_permission_state_attestation
readonly AUTHZ_DIGEST=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

setup() {
  LONG=$BATS_TEST_TMPDIR/long
  # 200 KB of lines that are none of the texts looked for.
  awk 'BEGIN { for (i = 0; i < 4000; i++) printf "later line %06d ...............................\n", i }' >"$LONG"
  export LONG AUTHZ_MIG
}

# strict <libraries> <code> [arguments...]: run code with the options custodexa.sh sets and the
# libraries loaded; LONG_TEXT is the long text.
strict() {
  local libs=$1 code=$2
  shift 2
  run bash -c 'set -euo pipefail
    CX_LANG_FLAG=en; src=$1 libs=$2 code=$3; shift 3
    . "$src/lib/common.sh"; cx_load_libs "$src"
    for l in $libs; do . "$src/lib/$l.sh"; done
    LONG_TEXT=$(cat "$LONG")
    eval "$code"' _ "$SRC" "$libs" "$code" "$@"
}

# summary [refs]: a complete permission summary.
summary() {
  printf '%s\n' authz.model=1 authz.snapshot=1 authz.catalog=0123456789abcdef "authz.digest=$AUTHZ_DIGEST" \
    authz.version=7 "authz.refs=${1:-ok}"
  printf 'authz.count.%s=1\n' roles user_roles group_roles binding_nodes nodes role_maps group_maps members groups principals
}

# ---------- no such pipeline in the scripts ----------

# What may stay, as "<file>: <command>", each with the reason a stopped writer changes no answer.
allowed() {
  sed '/^#/d' <<'LIST'
# one line written in one piece, or the exit code is not read
custodexa/lib/cmd_status.sh: head -n 1
custodexa/lib/env.sh: head -n1
custodexa/lib/pgconvert.sh: head -n 1
quickstart.sh: head -n1
# a text for the log; diff has already said "different" with its exit code
custodexa/lib/pgconvert.sh: head -n 1
# two version numbers, and only the text is compared
custodexa/lib/preflight.sh: head -n1
# cmp stops early only when the two differ, which is the failure reported
custodexa/lib/verify.sh: cmp -s - MANIFEST.json
# an endless source: stopping it is how this ends
quickstart.sh: head -c "$1"
LIST
}

@test "no pipeline in the host scripts ends in a command that stops reading early" {
  local found
  cd "$SRC/.."
  found=$(perl "$TESTS_DIR/pipe_scan.pl" custodexa/custodexa.sh custodexa/lib/*.sh custodexa/lang/*.sh get-custodexa.sh quickstart.sh)
  diff <(allowed | LC_ALL=C sort) <(printf '%s\n' "$found" | sed -E 's/:[0-9]+: /: /' | LC_ALL=C sort) || { printf '%s\n' "$found"; return 1; }
}

@test "release check: whether docker takes --platform is asked without a pipeline" {
  local found
  # What is left takes one line of a value, and its exit code is not read.
  found=$(perl "$TESTS_DIR/pipe_scan.pl" "$SRC/../../.github/scripts/verify-image.sh")
  [[ $found != *grep* ]] || { printf '%s\n' "$found"; return 1; }
}

@test "the scan reports each form that stops early and none that reads to the end" {
  local f=$BATS_TEST_TMPDIR/forms.sh
  cat >"$f" <<'FORMS'
a | grep -q x
a | grep -Fqx "x|y"
a | LC_ALL=C grep -F x -m 1
a |
  grep --quiet x
a \
  | head -n 1
a | sed 2q
a | sed -n '/x/{p;q;}'
a | awk '$1 == "x" { print; exit }'
a | awk '
  /x/ { print; exit }'
a | while read -r l; do [ "$l" != x ] || break; done
a | { read -r l; echo "$l"; }
a |& grep -q x
v=$(a | head -c 8)
FORMS
  run perl "$TESTS_DIR/pipe_scan.pl" "$f"
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [ "$(printf '%s\n' "$output" | sed -E 's/^.*forms.sh:([0-9]+):.*/\1/' | paste -sd' ')" = "1 2 3 5 7 8 9 10 11 13 14 15 16" ] \
    || { echo "$output"; return 1; }
  cat >"$f" <<'FORMS'
# a | grep -q x
a | grep -c x
a | grep -F "one -q two"
a || head -n 1 file
grep -q x <<<"$a"
head -n 1 file
a | sed 's/q/x/; $d'
a | sed -n '1,3p'
a | awk '{ n++ } END { exit !n }'
a | while read -r l; do echo "$l"; done
case $a in x | head) ;; esac
a | tail -n 1
FORMS
  run perl "$TESTS_DIR/pipe_scan.pl" "$f"
  # The case pattern on line 11 is text a scan cannot tell from a pipe; nothing else is reported.
  [ "$output" = "$f:11: head" ] || { echo "$output"; return 1; }
}

# ---------- the permission summary ----------

@test "snapshot: data with the permission model is never written as legacy, however long the migration list" {
  # shellcheck disable=SC2016
  strict snapshot 'cx_snap_backend() { cat "$1.out"; }; cd "$1"; cx_snap_authz "20260816_schema_baseline
$AUTHZ_MIG
$LONG_TEXT"' "$(summary >"$BATS_TEST_TMPDIR/permission-meta.out"; echo "$BATS_TEST_TMPDIR")"
  [ "$status" -eq 0 ] && [ "$output" = "$(summary)" ] || { echo "$status $output"; return 1; }
  # Whole lines only: a version that merely contains the name is another migration.
  # shellcheck disable=SC2016
  strict snapshot 'cx_snap_backend() { return 1; }; cx_snap_authz "x$AUTHZ_MIG
${AUTHZ_MIG}_later"'
  [ "$status" -eq 0 ] && [ "$output" = authz.model=legacy ] || { echo "$status $output"; return 1; }
  # The backend not answering still fails the summary, and nothing is printed.
  # shellcheck disable=SC2016
  strict snapshot 'cx_snap_backend() { return 1; }; cx_snap_authz "$AUTHZ_MIG"'
  [ "$status" -ne 0 ] && [ -z "$output" ] || { echo "$status $output"; return 1; }
}

@test "snapshot: the versions of a summary are recognised however much follows them" {
  # shellcheck disable=SC2016
  strict snapshot 'cx_snap_authz_known "authz.model=1
authz.snapshot=1
$LONG_TEXT"'
  [ "$status" -eq 0 ] || { echo "$status $output"; return 1; }
  local bad
  for bad in $'authz.model=2\nauthz.snapshot=1' $'authz.model=1\nauthz.snapshot=2' $'authz.model=11\nauthz.snapshot=1' $'authzxmodel=1\nauthz.snapshot=1' ''; do
    # shellcheck disable=SC2016
    strict snapshot 'cx_snap_authz_known "$1"' "$bad"
    [ "$status" -ne 0 ] || { echo "accepted: $bad"; return 1; }
  done
}

# reads_as <status> <text in the output> <snapshot file>: what the restore's reader says of it.
reads_as() {
  # shellcheck disable=SC2016
  strict cmd_restore 'cx_rs_authz_snapshot "$1"' "$3"
  [ "$status" -eq "$1" ] && [[ $output == *"$2"* ]] || { echo "want $1 '$2': $status $output"; return 1; }
}

@test "restore: a complete summary is accepted however long the migration list; a legacy one of such data never is" {
  local f=$BATS_TEST_TMPDIR/snapshot.txt
  { printf 'format=1\nmigration=%s\n' "$AUTHZ_MIG"; sed 's/^/migration=/' "$LONG"; summary; } >"$f"
  reads_as 0 "" "$f" || return 1
  { printf 'format=1\nmigration=%s\n' "$AUTHZ_MIG"; sed 's/^/migration=/' "$LONG"; echo authz.model=legacy; } >"$f"
  reads_as 1 'summary in the snapshot is incomplete' "$f" || return 1
  printf 'format=1\nmigration=20260816_schema_baseline\nauthz.model=legacy\n' >"$f"
  reads_as 0 "" "$f"
}

@test "restore: a summary in versions not read here, or of data without the model, is refused" {
  local f=$BATS_TEST_TMPDIR/snapshot.txt key
  for key in model snapshot; do
    { printf 'format=1\nmigration=%s\n' "$AUTHZ_MIG"; summary | sed "s/^authz.$key=.*/authz.$key=2/"; } >"$f"
    reads_as 1 'Restore it with the release that made it' "$f" || return 1
  done
  { printf 'format=1\nmigration=20260816_schema_baseline\n'; summary; } >"$f"
  reads_as 1 'summary in the snapshot is incomplete' "$f"
}

# ---------- the checks of an upgrade ----------

@test "after an upgrade: a fresh database is seen in a long log" {
  # shellcheck disable=SC2016
  strict "backup post_checks" 'CX_PC_LOG="start
2026/09/30 $CX_PC_BASELINE
$LONG_TEXT"; if cx_pc_empty 1 1; then echo fresh; else echo same; fi
  CX_PC_LOG=$LONG_TEXT; if cx_pc_empty 1 1; then echo fresh; else echo same; fi'
  [ "$status" -eq 0 ] && [ "$output" = $'fresh\nsame' ] || { echo "$status $output"; return 1; }
}

@test "after an upgrade: a lock held elsewhere, or here, is seen in a long log" {
  # shellcheck disable=SC2016
  strict "backup post_checks" 'cx_log() { :; }
    for t in "$CX_PC_LOCK_OTHER" "$CX_PC_LOCK_HELD" none; do
      CX_PC_ROWS=() CX_PC_LOG="a $t b
$LONG_TEXT"; cx_pc_lock; echo "${CX_PC_ROWS[0]}"; done'
  [ "$status" -eq 0 ] && [ "$output" = $'FAIL\nOK\nWARN' ] || { echo "$status $output"; return 1; }
}

@test "drain gate: an unseal earlier in a long log stops the run; so does a log that cannot be read" {
  # shellcheck disable=SC2016
  local code='cx_log() { :; }; cx_dg_get() { CX_DG_CODE=200 CX_DG_BODY="{\"state\":\"sealed\"}"; }
    docker() { case $1 in container) echo 2026-09-30T01:00:00Z ;; logs) cat "$DG_LOG" && return "$DG_RC" ;; esac; }
    if cx_dg_sealed_empty; then echo empty; else echo unknown; fi'
  export DG_LOG=$BATS_TEST_TMPDIR/log DG_RC=0
  { echo '[Seal] 已解封並換上完整路由（generation=1）'; cat "$LONG"; } >"$DG_LOG"
  strict "health drain_gate" "$code"
  [ "$status" -eq 0 ] && [ "$output" = unknown ] || { echo "$status $output"; return 1; }
  cp "$LONG" "$DG_LOG"
  strict "health drain_gate" "$code"
  [ "$status" -eq 0 ] && [ "$output" = empty ] || { echo "$status $output"; return 1; }
  DG_RC=1
  strict "health drain_gate" "$code"
  [ "$status" -eq 0 ] && [ "$output" = unknown ] || { echo "$status $output"; return 1; }
}

@test "drain gate: the queue depth is read from a long metrics page" {
  # shellcheck disable=SC2016
  strict "health drain_gate" 'cx_dg_get() { CX_DG_CODE=200 CX_DG_BODY="custodexa_audit_queue_depth 7
custodexa_audit_queue_depth 9
$LONG_TEXT"; }; d=$(cx_dg_depth); echo "$d"'
  [ "$status" -eq 0 ] && [ "$output" = 7 ] || { echo "$status $output"; return 1; }
}

# ---------- containers, images and folders ----------

@test "rollback check: the running database is found in a long list of services" {
  # shellcheck disable=SC2016
  strict "backup rollback_check" 'cx_db_external() { return 1; }; RC=0
    cx_compose() { echo postgres; cat "$LONG" && return "$RC"; }
    if cx_rb_db_running; then echo running; else echo no; fi
    RC=1; if cx_rb_db_running; then echo running; else echo no; fi
    cx_compose() { echo my-postgres; }; if cx_rb_db_running; then echo running; else echo no; fi'
  [ "$status" -eq 0 ] && [ "$output" = $'running\nno\nno' ] || { echo "$status $output"; return 1; }
}

@test "image store: containerd is recognised whatever follows the driver's status" {
  # shellcheck disable=SC2016
  strict "" 'docker() { echo "[[\"driver-type\",\"io.containerd.snapshotter.v1\"]]"; cat "$LONG"; }; cx_img_store; echo
    CX_IMG_STORE=""; docker() { echo "[[\"Backing Filesystem\",\"extfs\"]]"; }; cx_img_store; echo
    docker() { return 1; }; CX_IMG_STORE=""; cx_img_store'
  [ "$status" -eq 0 ] && [ "$output" = $'containerd\nclassic\nclassic' ] || { echo "$status $output"; return 1; }
}

# quickstart.sh runs from top to bottom, so a function of it is taken out to be tested.
@test "quickstart: a port this stack publishes is its own, however many addresses follow" {
  # shellcheck disable=SC2016
  strict "" 'eval "$(sed -n "/^published_by_this_stack() {/,/^}/p" "$1")"
    own() { if published_by_this_stack tls-proxy 443 "$1"; then echo own; else echo other; fi; }
    docker() { echo "0.0.0.0:443"; cat "$LONG"; }; own 443; own 44; own 3
    docker() { return 1; }; own 443' "$SRC/../quickstart.sh"
  [ "$status" -eq 0 ] && [ "$output" = $'own\nother\nother\nother' ] || { echo "$status $output"; return 1; }
}

@test "quickstart: the database password line is printed when there are several data folders" {
  # shellcheck disable=SC2016
  strict "" 'eval "$(sed -n "/^db_password_line() {/,/^}/p" "$1")"; ENV_FILE=/dev/null
    cx_fg_data_dirs() { echo /data/postgres; cat "$LONG"; }; rel_path() { echo "$1"; }; report() { echo "$2"; }
    db_password_line' "$SRC/../quickstart.sh"
  [ "$status" -eq 0 ] && [[ $output == *"(/data/postgres holds data;"* ]] || { echo "$status $output"; return 1; }
}

@test "form guard: the refusal is printed when there are several data folders" {
  # shellcheck disable=SC2016
  strict "" 'cx_fg_data_dirs() { echo /data/postgres; cat "$LONG"; }; cx_fg_head() { :; }; cx_fg_cmd() { :; }
    cx_fg_text() { echo "$2"; }; cx_fg_refuse_e2 db.example start'
  [ "$status" -eq 0 ] && [ "$output" = /data/postgres ] || { echo "$status $output"; return 1; }
}

@test "database conversion: the network of the old container is the first one listed" {
  # shellcheck disable=SC2016
  strict "backup pgconvert" 'cx_compose() { echo 0123456789ab; cat "$LONG"; }
    docker() { [ "${*: -1}" = 0123456789ab ] || return 1; echo net_a; cat "$LONG"; }; n=$(cx_pgc_network) || exit 9; echo "$n"'
  [ "$status" -eq 0 ] && [ "$output" = net_a ] || { echo "$status $output"; return 1; }
}

@test "stop record: the first container of a service is recorded and the run goes on" {
  # shellcheck disable=SC2016
  strict "backup pgconvert pgresume" 'cx_up_services() { echo backend; }; cx_state_save() { :; }; cx_log() { :; }; CX_ROOT=/x
    cx_compose() { echo 0123456789ab; cat "$LONG"; }; cx_pgr_record_stop; cx_state_get last_upgrade.app_stop.ids'
  [ "$status" -eq 0 ] && [ "$output" = backend=0123456789ab ] || { echo "$status $output"; return 1; }
}

@test "snapshot: a value is read however much the file holds, and a file that is missing fails" {
  local f=$BATS_TEST_TMPDIR/snapshot.txt
  { echo usable=true; sed 's/^/usable=/' "$LONG"; } >"$f"
  # shellcheck disable=SC2016
  strict snapshot 'v=$(cx_snap_get "$1" usable); echo "$v"; v=$(cx_snap_get "$1" absent); echo "[$v]"
    if cx_snap_get "$1.none" usable 2>/dev/null; then echo read; else echo missing; fi' "$f"
  [ "$status" -eq 0 ] && [ "$output" = $'true\n[]\nmissing' ] || { echo "$status $output"; return 1; }
}

# ---------- a backup checks its own summary ----------

# model_host: the deployment's data has the permission model; the backend answers with <refs>.
model_host() {
  backup_host ui
  fake sleep ':'
  printf '%s\n' "$AUTHZ_MIG" >>"$DB/migrations"
  summary "${1:-ok}" >"$DB/authz.meta"
  model_hook
}
# model_hook: the one-shot command of the backend answers before the host's other hook.
model_hook() {
  mv "$FAKE_DOCKER_REPLAY/hook" "$FAKE_DOCKER_REPLAY/model-base"
  cat >"$FAKE_DOCKER_REPLAY/hook" <<'HOOK'
#!/bin/bash
case " $* " in *' backend ./custodexa permission-meta '*) cat "$DB/authz.meta"; exit 0 ;; esac
exec "$FAKE_DOCKER_REPLAY/model-base" "$@"
HOOK
  chmod +x "$FAKE_DOCKER_REPLAY/hook"
}
# wrong_summary <release folder> [summary]: the release's script writes this summary whatever the data
# holds; without one, the summary of data without the model.
wrong_summary() {
  printf '%s\n' "${2:-authz.model=legacy}" >"$DB/authz.wrong"
  printf '%s\n' "cx_snap_authz() { cat '$DB/authz.wrong'; }" >>"$1/lib/snapshot.sh"
}
no_file() { ! compgen -G "$ROOT/backups/custodexa-backup-*" >/dev/null || { ls -lA "$ROOT/backups"; return 1; }; }

@test "backup: a summary a restore would refuse fails the backup; no file, not recorded as made" {
  model_host
  clock
  wrong_summary "$ROOT/releases/1.13.0"
  backup_run en --yes
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  [[ $output == *'[FAIL] 6/7'* && $output == *'The backup did not finish and no backup file was made'* ]] || { echo "$output"; return 1; }
  no_file || return 1
  [ "$(jq -r '."last_backup.result"' "$ROOT/state.json")" = failed ] && [ -z "$(bk_pointer)" ] || return 1
  grep -q 'FAIL.*permission summary: authz' "$ROOT"/logs/backup-*.log || { cat "$ROOT"/logs/backup-*.log; return 1; }
}

@test "backup: a complete summary is in the file; one with findings still makes the file, marked not usable" {
  local refs
  for refs in ok findings:2; do
    rm -rf "${BATS_TEST_TMPDIR:?}"/{opt,db,host,replay}
    model_host "$refs"
    clock
    backup_run en --yes
    [ "$status" -eq 0 ] || { echo "$refs: $output"; return 1; }
    bk_one || return 1
    diff <(bk_member snapshot.txt | grep '^authz\.') <(summary "$refs") || return 1
    [ "$(bk_member snapshot.txt | sed -n 's/^usable=//p')" = "$([ "$refs" = ok ] && echo true || echo false)" ] || return 1
  done
}

@test "upgrade: its automatic backup checks the summary too; no file, and the version is not switched" {
  upgraded_host ui
  clock 0 3 0 41 0 4 0 11
  printf '%s\n' "$AUTHZ_MIG" >>"$DB/migrations"
  summary >"$DB/authz.meta"
  model_hook
  wrong_summary "$ROOT/releases/1.13.2"
  run bash "$ROOT/releases/1.13.2/custodexa.sh" upgrade --lang en --yes </dev/null
  [ "$status" -eq 1 ] || { echo "$status $output"; return 1; }
  no_file || return 1
  [ "$(readlink "$ROOT/current")" = releases/1.13.0 ] || return 1
  if grep -qx up "$DB/events"; then cat "$DB/events"; return 1; fi
  [ "$(jq -r '."last_upgrade.step"' "$ROOT/state.json")" = 7 ] && [ -z "$(jq -r '."last_backup.file" // ""' "$ROOT/state.json")" ]
}

@test "backup: a summary in versions a restore does not read, or of data without the model, fails it too" {
  local case reason
  for case in model snapshot nomodel; do
    rm -rf "${BATS_TEST_TMPDIR:?}"/{opt,db,host,replay}
    model_host
    clock
    reason=authz_version
    if [ "$case" = nomodel ]; then
      reason=authz
      sed -i "/^$AUTHZ_MIG\$/d" "$DB/migrations"
      wrong_summary "$ROOT/releases/1.13.0" "$(summary)"
    else
      wrong_summary "$ROOT/releases/1.13.0" "$(summary | sed "s/^authz.$case=.*/authz.$case=2/")"
    fi
    backup_run en --yes
    [ "$status" -eq 1 ] && [[ $output == *'[FAIL] 6/7'* ]] || { echo "$case: $output"; return 1; }
    no_file || return 1
    grep -q "FAIL.*permission summary: $reason\$" "$ROOT"/logs/backup-*.log || { cat "$ROOT"/logs/backup-*.log; return 1; }
  done
}

@test "backup of an external database: a complete summary is in the file; a wrong one fails, no file" {
  model_host
  clock
  host_arch x86_64
  printf '%s\n' 18683107737 >"$DB/size"
  bk_external
  backup_run en --yes
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  bk_one || return 1
  [ "$(bk_mf db.location)" = external ] || return 1
  diff <(bk_member snapshot.txt | grep '^authz\.') <(summary) || return 1
  local before
  before=$(bk_pointer)
  rm -rf "$ROOT/backups" "$ROOT/logs"
  clock
  wrong_summary "$ROOT/releases/1.13.0"
  backup_run en --yes
  [ "$status" -eq 1 ] && [[ $output == *'[FAIL] 6/7'* ]] || { echo "$output"; return 1; }
  no_file || return 1
  [ "$(jq -r '."last_backup.result"' "$ROOT/state.json")" = failed ] && [ "$(bk_pointer)" = "$before" ] || return 1
  grep -q 'FAIL.*permission summary: authz$' "$ROOT"/logs/backup-*.log || { cat "$ROOT"/logs/backup-*.log; return 1; }
}

@test "restore: the safety backup checks its summary before its file is made; nothing is covered" {
  rs_safety_host
  printf '%s\n' "$AUTHZ_MIG" >>"$DB/migrations"
  summary >"$DB/authz.meta"
  model_hook
  wrong_summary "$ROOT/current"
  jq -S 'with_entries(select(.key|startswith("last_backup.")))' "$ROOT/state.json" >"$BATS_TEST_TMPDIR/before.json"
  rs_safety_run
  rs_safety_failed || return 1
  no_file || return 1
  grep -q 'FAIL.*permission summary: authz$' "$ROOT"/logs/restore-*.log || { cat "$ROOT"/logs/restore-*.log; return 1; }
  jq -S 'with_entries(select(.key|startswith("last_backup.")))' "$ROOT/state.json" | diff "$BATS_TEST_TMPDIR/before.json" -
}
