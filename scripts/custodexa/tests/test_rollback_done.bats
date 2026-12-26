#!/usr/bin/env bats
load helper
load install_host
load backup_host
load upgrade_host
load rollback_host
load pgconvert_host

setup() { host_workdir; rb_cached ready; }

compatible() {
  echo new_structure >>"$DB/migrations"
  jq '.rollback_compatible=["1.16.1"]' "$ROOT/current/MANIFEST.json" >"$DB/m"
  mv "$DB/m" "$ROOT/current/MANIFEST.json"
}

crossed() {
  pgc_manifest "$ROOT/releases/1.16.1" without 16
  pgc_manifest "$ROOT/current" with 18
  bk_state_set last_upgrade.db_convert.result "done"
  pgc_version 16 postgres
  pgc_version 18 postgresql 18/docker
  echo 160015 >"$DB/server_version_num"
}

closing() {
  local expected=$1 lang=${2:-en} backup
  backup="$ROOT/$(rb_state last_upgrade.backup)"
  [ "$(rb_state last_upgrade.backup_kind)" != external ] || backup+=/external.txt
  cp "$ROOT/state.json" "$DB/before"
  : >"$DB/events"
  : >"$FAKE_DOCKER_LOG"
  run bash -euc '
    . "$1/lib/common.sh"; CX_LANG_FLAG=$3; cx_load_libs "$1"
    . "$1/lib/cmd_upgrade.sh"
    CX_ROOT=$2; cx_state_load "$2/state.json"; cx_bk_vars
    CX_UP_TARGET=$(cx_state_get last_upgrade.to)
    CX_UP_BACKUP=$(cx_state_get last_upgrade.backup)
    CX_UP_BACKUP_KIND=$(cx_state_get last_upgrade.backup_kind)
    CX_UP_BACKUP_DIR=$CX_ROOT/$CX_UP_BACKUP
    CX_LOG_FILE=$CX_ROOT/$(cx_state_get last_upgrade.log)
    CX_OVERLAYS=$(cx_state_get current.overlays)
    cx_pc_row OK pc_version "$CX_UP_TARGET"
    if [ "$4" = changed ]; then cx_pc_row OK pc_mig_one new_structure; fi
    export PROBE_PARENT=$$
    cx_up_done' _ "$SRC" "$ROOT" "$lang" "${3:-}"
  [ "$status" = 0 ] || { echo "$output"; return 1; }
  cmp "$ROOT/state.json" "$DB/before" || return 1
  [ "$(rb_state last_upgrade.result)" = succeeded ] || return 1
  ! grep -Eq '^(stop|up|start)' "$DB/events" || return 1
  ! grep -Eq ' (start|stop|restart|up|down|pull) ' "$FAKE_DOCKER_LOG" || return 1
  echo "$output"
  case "$expected" in
    rollback)
      [[ $output == *"custodexa.sh rollback --lang $lang"* && $output != *"custodexa.sh restore"* ]] || return 1
      rb_run "$lang" --yes
      [ "$status" = 0 ] || { echo "$output"; return 1; } ;;
    restore)
      [[ $output == *"custodexa.sh restore $backup --lang $lang"* && $output != *"custodexa.sh rollback"* ]] || return 1
      [ "$lang" != en ] || [[ $output == *'data created since the upgrade is'* ]] ;;
    manual)
      [[ $output != *"custodexa.sh restore"* && $output != *"custodexa.sh rollback"* ]] || return 1
      [ "$(grep -Fo "$backup" <<<"$output" | wc -l)" -eq 1 ] || return 1
      [ "$lang" != en ] || [[ $output == *'restore the backup below by hand'* ]] ;;
  esac
}

changed_screen() {
  local kind=$1 expected=$2 lang path missing=0
  echo new_structure >>"$DB/migrations"
  for lang in en zh-TW ja; do
    closing "$expected" "$lang" changed || return 1
    path="$TESTS_DIR/snapshots/rollback-upgrade-$kind.$lang.txt"
    printf '%s\n' "$output" | sed "s#$ROOT#/opt/custodexa#g" >"$DB/screen"
    if [ ! -f "$path" ]; then
      printf '# SNAPSHOT %s %s\n' "${path##*/}" "$(base64 -w0 "$DB/screen")" >&3
      missing=1
      continue
    fi
    diff "$path" "$DB/screen" || return 1
  done
  [ "$missing" = 0 ]
}

@test "done: matching images and migrations allow rollback" { closing rollback; }
@test "done: missing previous image" {
  echo 1 >"$FAKE_DOCKER_REPLAY/image_inspect_--format_{{.Id}}_ghcr.io-custodexa-backend-1.16.1.rc"
  closing restore
}
@test "done: previous image ID differs" {
  docker_says "image_inspect_--format_{{.Id}}_ghcr.io-custodexa-frontend-1.16.1" "$(up_digest wrong)"
  closing restore
}
@test "done: compatibility with missing snapshot" {
  compatible
  rm "$ROOT/$(rb_state last_upgrade.snapshot)"
  closing restore
}
@test "done: compatibility with failed query" { compatible; echo 1 >"$DB/migrations.rc"; closing restore; }
@test "done: compatibility with readable migrations" { compatible; closing rollback; }
@test "done: major change with retained folder" { crossed; closing rollback; }
@test "done: major change without retained folder" { crossed; mv "$ROOT/data/postgres" "$DB/old"; closing restore; }
@test "done: major change with wrong old major" { crossed; echo 15 >"$ROOT/data/postgres/PG_VERSION"; closing restore; }
@test "done: missing backup file" {
  echo new_structure >>"$DB/migrations"
  rm "$ROOT/$(rb_state last_upgrade.backup)"
  closing manual
}
@test "done: previous version before minimum" { rb_cached ready ui 1.15.2; closing manual; }
@test "done: interrupted rollback blocks a fresh rollback" { bk_state_set last_rollback.result in_progress; bk_state_set last_rollback.step 2; closing restore; }
@test "done: interrupted backup" { bk_state_set last_backup.result in_progress; bk_state_set last_backup.step 2; closing restore; }

@test "done: changed schema with script backup" { changed_screen script restore; }
@test "done: changed schema with own backup" { rb_cached external; changed_screen external manual; }

@test "done: interrupted load only warns and allows rollback" {
  bk_state_set load.result in_progress
  bk_state_set load.step 1
  closing rollback
}

@test "rollback: interrupted backup refuses before confirmation" {
  bk_state_set last_backup.result in_progress
  bk_state_set last_backup.step 2
  rb_run en --yes
  [ "$status" = 3 ] || { echo "$output"; return 1; }
  [ "$(rb_state last_upgrade.result)" = succeeded ]
  if grep -Eq '^(stop|up|start)' "$DB/events"; then return 1; fi
}

@test "done: query diagnostics go only to the upgrade log" {
  # shellcheck disable=SC2016 # expanded by the fake docker executable
  hook_before 'case "$*" in *schema_migrations*) echo "psql: query unavailable" >&2; exit 1 ;; esac'
  closing restore
  [[ $output != *"psql: query unavailable"* ]]
  grep -q "psql: query unavailable" "$ROOT/$(rb_state last_upgrade.log)"
}

@test "done: a stuck query times out and leaves no running child" {
  # shellcheck disable=SC2016 # expanded by the fake docker executable
  hook_before 'case "$*" in *schema_migrations*) echo $$ >"$DB/query.pid"; exec /bin/sleep 45 ;; esac'
  local start=$SECONDS
  closing restore
  [ "$((SECONDS - start))" -lt 20 ]
  [ -s "$DB/query.pid" ]
  if kill -0 "$(cat "$DB/query.pid")" 2>/dev/null; then return 1; fi
  grep -q "rollback check timed out" "$ROOT/$(rb_state last_upgrade.log)"
}

@test "done: interrupting the check cannot turn success into failure" {
  # shellcheck disable=SC2016 # expanded by the fake docker executable
  hook_before 'case "$*" in *schema_migrations*)
    echo $$ >"$DB/query.pid"
    kill -INT "$PROBE_PARENT"
    exec /bin/sleep 45 ;;
  esac'
  local start=$SECONDS
  closing restore
  [ "$((SECONDS - start))" -lt 10 ]
  [[ $output != *"Interrupted at step"* && $output != *"[FAIL]"* ]]
  [ -s "$DB/query.pid" ]
  if kill -0 "$(cat "$DB/query.pid")" 2>/dev/null; then return 1; fi
}
