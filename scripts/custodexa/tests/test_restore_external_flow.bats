#!/usr/bin/env bats
# A restore of an external database deployment from the file to the end on this host: before the
# stop this host's own backend is only listed; once the restore stopped the services itself, the
# safety backup takes the database through the external export, the last look for connections comes
# before anything is renamed, and one transaction empties and fills the database. A connection that
# is still there after the stop holds the restore at step 2 with nothing overwritten.
load helper
load install_host
load backup_host
load upgrade_host
load restore_host
load restore_ext_flow_host
load rollback_host
flow_host() {
  rs_ext_flow_host
  # This host's backend is connected until the restore stops it.
  printf '%s\n' '172.18.0.5 custodexa-backend' >"$DB/activity"
  : >"$DB/activity.after-stop"
}
setup() {
  host_workdir
  host_cache flow flow_host
}
digest_now() { cat "$DB/ext.digest" 2>/dev/null || echo before; }
# clients_kept: the deployment still records the three clients it has (a later backup, upgrade or
# restore finds them by these IDs).
clients_kept() {
  [ "$(jq -r '."current.tool_image_ids" // ""' "$ROOT/state.json")" = \
    "pgclient16=${BK_PGC_ID[16]} pgclient17=${BK_PGC_ID[17]} pgclient18=${BK_PGC_ID[18]}" ] ||
    { jq -r '."current.tool_image_ids" // "(none)"' "$ROOT/state.json"; return 1; }
}

@test "restore external flow: same host, the restore stops the services itself and completes" {
  rs_ext_flow_run
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; return 1; }
  # Listed before the stop, not refused; after it: the safety backup's export, then the last look
  # for connections, then the one transaction.
  [ "$(grep -E '^(stop|pg_dump|psql activity|psql import)$' "$DB/events" | uniq | sed "/^psql import$/q" | paste -sd ' ')" = \
    'psql activity stop psql activity pg_dump psql activity stop psql activity psql import' ] || { grep -E "^(stop|pg_dump|psql activity|psql import)$" "$DB/events" | uniq | paste -sd " "; return 1; }
  [ "$(digest_now)" = imported ] || return 1
  [ "$(jq -r '."last_restore.safety"' "$ROOT/state.json")" = script ] || return 1
  # The safety backup's database part is the external export (the client container, not postgres).
  grep -- '--entrypoint pg_dump' "$FAKE_DOCKER_LOG" | grep -q -- "--name custodexa-backup-tool-" || { cat "$FAKE_DOCKER_LOG"; return 1; }
  ! grep -q 'exec -T postgres' "$FAKE_DOCKER_LOG" || { grep 'exec -T postgres' "$FAKE_DOCKER_LOG"; return 1; }
  [[ $output == *'Restore done'* ]] || { echo "$output"; return 1; }
  clients_kept
  # The preview keeps no database folder; this host's own backend is listed, not refused; the
  # steps of an external database.
  [[ $output != *'postgres.before-restore'* && $output == *'  Kept           the current audit and certificate folders are'* ]] || { echo "$output"; return 1; }
  [[ $output == *'it; 1 other connections now (from 172.18.0.5, application'* ]] || { echo "$output"; return 1; }
  [[ $output == *'[ OK ]  2/10  Stop the services (the external database is not affected)'* ]] || { echo "$output"; return 1; }
  [[ $output == *'[ OK ]  5/10  Make sure no other connection is open'* ]] || { echo "$output"; return 1; }
  [[ $output == *'[ OK ]  6/10  Empty and import the database (one transaction)'* ]] || { echo "$output"; return 1; }
  [[ $output != *'database keeps running'* && $output != *'Import the database '* ]] || { echo "$output"; return 1; }
}

@test "restore external flow: same host, after a rolled-back import --revert puts the safety backup back through the external client" {
  echo 3 >"$DB/import.rc"
  rs_ext_flow_run
  [ "$status" = 1 ] && [ "$(digest_now)" = before ] || { echo "$status $output"; return 1; }
  rm -f "$DB/import.rc"
  : >"$DB/events"
  run bash "$ROOT/custodexa.sh" restore --revert --yes --lang en </dev/null
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = reverted ] || { echo "$status $output"; jq . "$ROOT/state.json"; return 1; }
  # The safety backup's database went in through the external client's one transaction.
  grep -qx 'psql import' "$DB/events" || { cat "$DB/events"; return 1; }
  [ "$(cat "$DB/ctr/backend")" = running ] || return 1
  # An external deployment has no database folder here: none is listed, renamed or made.
  [[ $output != *'postgres.partial-restore'* ]] || { echo "$output"; return 1; }
  ! compgen -G "$ROOT/data/postgres.*-restore-*" >/dev/null || { ls "$ROOT/data"; return 1; }
  clients_kept || return 1
  rs_ext_clean
}

# A run that carries on after the database check (here: not ready in time, then --resume) reads
# the restored database again at the end; it chooses the external client itself.
@test "restore external flow: same host, carrying on after the database check finishes through the external client" {
  echo 1 >"$DB/health.rc"
  rs_ext_flow_run
  [ "$status" = 1 ] && [ "$(rs_ext_flow_result)" = in_progress ] || { echo "$status $output"; return 1; }
  [ "$(digest_now)" = imported ] || return 1
  rm -f "$DB/health.rc"
  rs_ext_flow_resume
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; jq . "$ROOT/state.json"; return 1; }
  [[ $output != *'no database client for an external database chosen'* ]] || { echo "$output"; return 1; }
  [[ $output == *'Restore done'* ]] || { echo "$output"; return 1; }
  clients_kept || return 1
  rs_ext_clean
}

# The external database behind an external ingress too: openssl is a tool image of that form
# (backup encryption), loaded from an offline bundle on the containerd store, so this host knows
# it only by the deployment's record. Once the restore placed its files, the record still names
# openssl as well as the three clients (a later encrypted backup, upgrade or restore finds it).
ingress_too() {
  bk_state_set current.overlays "external-ingress external-database"
  bk_state_set current.image_ids "guacd=$RS_X_SVC backend=$RS_X_SVC frontend=$RS_X_SVC"
  bk_state_set current.tool_image_ids "openssl=$RS_X_OSSL $(jq -r '."current.tool_image_ids"' "$ROOT/state.json")"
  printf '%s\n' "$RS_X_OSSL" >>"$DB/images"
  rm -rf "$ROOT/tls"
  # A backup of an overlays-layout release (1.22 and before): its overlay files and COMPOSE_FILE notation.
  touch "$ROOT/current/compose.external-ingress.yml"
  bk_env_set COMPOSE_FILE current/compose.yml:current/compose.external-ingress.yml:current/compose.external-database.yml
}
ingress_host() {
  rm -rf "$BATS_TEST_TMPDIR/source"
  RS_X_OSSL=sha256:7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e
  RS_X_BEFORE=ingress_too flow_host
}
@test "restore external flow: behind an external ingress too, the restore keeps openssl and the three clients on record" {
  # This form's host instead of the one setup laid out.
  host_cache flow-ingress ingress_host
  # The host has openssl under the bundle's ID only, not under the release's index digest.
  grep -vxF "$BK_OPENSSL_ID" "$DB/images" >"$BATS_TEST_TMPDIR/images" || true
  cp "$BATS_TEST_TMPDIR/images" "$DB/images"
  [ "$(/usr/bin/tar -xOf "$RS_X_FILE" backup-manifest.json | jq -r '."deploy.overlays"')" = "external-ingress external-database" ] || return 1
  rs_ext_flow_run
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; return 1; }
  [ "$(jq -r '."current.tool_image_ids" // ""' "$ROOT/state.json")" = \
    "openssl=$RS_X_OSSL pgclient16=${BK_PGC_ID[16]} pgclient17=${BK_PGC_ID[17]} pgclient18=${BK_PGC_ID[18]}" ] ||
    { jq -r '."current.tool_image_ids" // "(none)"' "$ROOT/state.json"; return 1; }
}

# Restore the earlier backup with a newer engine. Only the old bundle is
# recorded by load. The new clients are known by their installation IDs.
external_switch() {
  local newer=$ROOT/releases/1.16.2
  cp -a "$ROOT/current/." "$newer"
  printf '1.16.2\n' >"$newer/VERSION"
  jq '.version="1.16.2"' "$ROOT/current/MANIFEST.json" >"$newer/MANIFEST.json"
  jq -r '."current.image_ids" | split(" ")[]' "$ROOT/state.json" >"$newer/image-ids.env"
  ln -sfn releases/1.16.2 "$ROOT/current"
  bk_state_set current.version 1.16.2
  bk_state_set current.release_dir releases/1.16.2
  bk_state_set current.images_env releases/1.16.2/images.env
  bk_state_set previous.version 1.16.0
  bk_state_set previous.image_ids "backend=$RS_X_SVC frontend=$RS_X_SVC"
  bk_state_set previous.tool_image_ids "pgclient18=${BK_PGC_ID[18]} pgclient17=${BK_PGC_ID[17]} pgclient16=${BK_PGC_ID[16]}"
  previous_keys >"$BATS_TEST_TMPDIR/previous.json"
  echo sealed >"$DB/seal"
  run bash "$newer/custodexa.sh" restore "$RS_X_FILE" --same-host --yes --confirm-data-loss --lang en </dev/null
  [ "$status" = 4 ] && [ "$(jq -r '."current.version"' "$ROOT/state.json")" = 1.16.0 ] || { echo "$status $output"; return 1; }
  echo unsealed >"$DB/seal"
}
external_finish() {
  run bash "$ROOT/releases/1.16.2/custodexa.sh" restore --resume --lang en </dev/null
}

@test "restore external flow: the previous release identifies the offline clients after unsealing" {
  external_switch || return 1
  diff -u "$BATS_TEST_TMPDIR/previous.json" <(previous_keys) || return 1
  external_finish
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; return 1; }
  [ "$(jq -r '."previous.version"' "$ROOT/state.json")" = 1.16.2 ]
  [ "$(grep -cx 'psql import' "$DB/events")" = 1 ]
}

@test "restore external flow: a different previous version or client ID cannot finish a restore" {
  local ids snapshot
  external_switch || return 1
  snapshot=$(jq -r '."last_restore.staging"' "$ROOT/state.json")/state-before.json
  ids=$(jq -r '."current.tool_image_ids"' "$snapshot")
  # Finish rebuilds previous from the displaced installation on each retry.
  sed -i 's/"current.version": "1.16.2"/"current.version": "1.16.1"/' "$snapshot"
  external_finish
  [ "$status" = 1 ] && [ "$(rs_ext_flow_result)" = in_progress ] || { echo "$status $output"; return 1; }
  [[ $output == *'PostgreSQL 18 client image'* && $output == *'offline image bundle for 1.16.2'* &&
    $output == *"sudo $ROOT/releases/1.16.2/custodexa.sh restore --resume"* && $output != *'Restore done'* ]] ||
    { echo "$output"; return 1; }

  sed -i -e 's/"current.version": "1.16.1"/"current.version": "1.16.2"/' \
    -e "/current.tool_image_ids/s/pgclient17=${BK_PGC_ID[17]}/pgclient17=${BK_PGC_ID[16]}/" "$snapshot"
  external_finish
  [ "$status" = 1 ] && [ "$(rs_ext_flow_result)" = in_progress ] &&
    [[ $output == *'PostgreSQL 17 client image'* && $output == *'offline image bundle for 1.16.2'* ]] ||
    { echo "$status $output"; return 1; }

  # Loading the engine bundle gives the same command a verified ID on retry.
  bk_state_set load.version 1.16.2
  bk_state_set load.image_ids "$ids"
  external_finish
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; return 1; }
  [ "$(grep -cx 'psql import' "$DB/events")" = 1 ]
}

previous_keys() {
  jq -S 'with_entries(select(.key | startswith("previous.")))' "$ROOT/state.json"
}

external_revert() {
  printf '%s\n' '{"status":"ok","version":"1.16.2"}' >"$DB/health"
  run bash "$ROOT/releases/1.16.2/custodexa.sh" restore --revert --yes --lang en </dev/null
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = reverted ] || { echo "$status $output"; return 1; }
  [ "$(jq -r '."current.version"' "$ROOT/state.json")" = 1.16.2 ] || return 1
  diff -u "$BATS_TEST_TMPDIR/previous.json" <(previous_keys) || return 1
  [[ $output == *"Back on the safety backup (1.16.2)"* ]] || { echo "$output"; return 1; }
  rs_ext_clean
}

@test "restore external flow: reverting while awaiting unseal keeps the previous release for another restore" {
  external_switch || return 1
  external_revert || return 1
  # There is no load record to fall back on when placing the earlier release.
  bk_state_set load.version ""
  bk_state_set load.image_ids ""
  printf '%s\n' '{"status":"ok","version":"1.16.0"}' >"$DB/health"
  run bash "$ROOT/releases/1.16.2/custodexa.sh" restore "$RS_X_FILE" --same-host --yes --confirm-data-loss --lang en </dev/null
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; return 1; }
  [ "$(jq -r '."current.version"' "$ROOT/state.json")" = 1.16.0 ]
  clients_kept || return 1
  rs_ext_clean
}

@test "restore external flow: reverting after a missing client at finish restores every previous key" {
  external_switch || return 1
  cp "$DB/images.ref" "$DB/with-clients"
  grep -v ":${BK_PGC_TAG[18]} " "$DB/with-clients" >"$DB/images.ref"
  external_finish
  [ "$status" = 1 ] && [ "$(rs_ext_flow_result)" = in_progress ] &&
    [[ $output == *'PostgreSQL 18 client image'* && $output == *'offline image bundle for 1.16.2'* ]] ||
    { echo "$status $output"; return 1; }
  cp "$DB/with-clients" "$DB/images.ref"
  # A retry must also replace a previous record left by an earlier attempt.
  bk_state_set previous.version 1.16.2
  bk_state_set previous.release_dir releases/1.16.2
  bk_state_set previous.tool_image_ids ""
  external_revert
}

# Each invocation starts a new shell, including the one after manual unseal.
external_revert_sealed() {
  external_switch || return 1
  echo sealed >"$DB/seal"
  printf '%s\n' '{"status":"ok","version":"1.16.2"}' >"$DB/health"
  run bash "$ROOT/releases/1.16.2/custodexa.sh" restore --revert --yes --lang en </dev/null
  [ "$status" = 4 ] && [[ $output == *'restore --revert'* ]] || { echo "$status $output"; return 1; }
  echo unsealed >"$DB/seal"
}

@test "restore external flow: a fresh revert after a second unseal finishes the safety restore" {
  external_revert_sealed || return 1
  external_revert || return 1
  [ "$(grep -cx 'psql import' "$DB/events")" = 2 ]
  printf '%s\n' '{"status":"ok","version":"1.16.0"}' >"$DB/health"
  run bash "$ROOT/releases/1.16.2/custodexa.sh" restore "$RS_X_FILE" --same-host --yes --confirm-data-loss --lang en </dev/null
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; return 1; }
}

@test "restore external flow: missing image after the second unseal keeps revert pending until verified" {
  external_revert_sealed || return 1
  cp "$DB/images.ref" "$DB/with-clients"
  grep -v ":${BK_PGC_TAG[18]} " "$DB/with-clients" >"$DB/images.ref"
  for attempt in 1 2; do
    run bash "$ROOT/releases/1.16.2/custodexa.sh" restore --revert --yes --lang en </dev/null
    [ "$status" = 1 ] && [ "$(rs_ext_flow_result)" = in_progress ] &&
      [[ $output == *'PostgreSQL 18 client image'* && $output == *'offline image bundle for 1.16.2'* &&
        $output == *"sudo $ROOT/releases/1.16.2/custodexa.sh restore --revert"* && $output != *'restore --resume'* ]] ||
      { echo "$attempt: $status $output"; return 1; }
  done
  cp "$DB/with-clients" "$DB/images.ref"
  external_revert || return 1
  [ "$(grep -cx 'psql import' "$DB/events")" = 2 ]
}

# Stop after the real phase write. No variables survive into the next CLI.
external_phase_cuts() {
  cat >>"$ROOT/current/lib/cmd_restore.sh" <<'HARNESS'
eval "$(declare -f cx_rs_phase | sed '1s/cx_rs_phase/rs_x_phase/')"
cx_rs_phase() {
  rs_x_phase "$@" || return 1
  [ "${RS_X_CUT:-}" != "$1" ] || return 1
}
eval "$(declare -f cx_rs_record | sed '1s/cx_rs_record/rs_x_record/')"
cx_rs_record() {
  rs_x_record || return 1
  [ "${RS_X_CUT:-}" != checked ]
}
HARNESS
}

@test "restore external flow: fresh resume at every phase after an interrupted upgrade" {
  external_phase_cuts
  bk_server 18.2
  bk_state_set last_upgrade.result in_progress
  bk_state_set last_upgrade.step 10
  export RS_X_CUT=checked
  rs_ext_flow_run
  for phase in checked prepared safety stopped swapped imported db_checked placed started awaiting_unseal done; do
    if [ "$phase" != checked ]; then
      export RS_X_CUT=$phase
      [ "$phase" != awaiting_unseal ] || echo sealed >"$DB/seal"
      [ "$phase" != done ] || echo unsealed >"$DB/seal"
      if [ "$phase" = stopped ]; then : >"$DB/db-runs"; fi
      rs_ext_flow_resume
      if [ "$phase" = stopped ]; then
        grep -q "${BK_PGC_ID[18]} psql activity" "$DB/db-runs" || { cat "$DB/db-runs"; return 1; }
      fi
    fi
    [ "$status" = 1 ] && [ "$(jq -r '."last_restore.phase"' "$ROOT/state.json")" = "$phase" ] &&
      [ "$(rs_ext_flow_result)" = in_progress ] || { echo "$phase: $status $output"; return 1; }
  done
  unset RS_X_CUT
  rs_ext_flow_resume
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = succeeded ] || { echo "$status $output"; return 1; }
  jq -e '."last_upgrade.handed_to" == "restore" and ."last_upgrade.settled_by" == "restore"' "$ROOT/state.json"
  [ "$(grep -cx 'psql import' "$DB/events")" = 1 ]
  clients_kept || return 1
  rs_ext_clean
}

@test "restore external flow: fresh revert at every safety restore phase" {
  external_phase_cuts
  external_switch || return 1
  local stage
  stage=$(jq -r '."last_restore.staging"' "$ROOT/state.json")/revert
  printf '%s\n' '{"status":"ok","version":"1.16.2"}' >"$DB/health"
  for phase in stopped swapped imported db_checked placed started awaiting_unseal done; do
    export RS_X_CUT=$phase
    [ "$phase" != awaiting_unseal ] || echo sealed >"$DB/seal"
    [ "$phase" != done ] || echo unsealed >"$DB/seal"
    run bash "$ROOT/releases/1.16.2/custodexa.sh" restore --revert --yes --lang en </dev/null
    [ "$status" = 1 ] && [ "$(cat "$stage/phase")" = "$phase" ] &&
      [ "$(rs_ext_flow_result)" = in_progress ] || { echo "$phase: $status $output"; return 1; }
  done
  unset RS_X_CUT
  [ -d "$stage/files-audit" ] && [ ! -e "$stage/missing-recordings.txt" ] || return 1
  external_revert || return 1
  [ -f "$stage/missing-recordings.txt" ]
  [ "$(grep -cx 'psql import' "$DB/events")" = 2 ]
}

@test "restore external flow: interrupted safety cleanup retries with the completion screen and no extracted files" {
  external_revert_sealed || return 1
  local stage engine=$ROOT/releases/1.16.2
  stage=$(jq -r '."last_restore.staging"' "$ROOT/state.json")/revert
  mkdir -p "$stage/files-tls/tls" "$stage/files-recordings/recordings" "$stage/sql"
  touch "$stage/files-tls/tls/privkey.pem" "$stage/files-recordings/recordings/session.cast" "$stage/sql/body.sql"
  cat >>"$engine/lib/cmd_restore.sh" <<'HARNESS'
if [ "${RS_CUT_CLEAR:-}" = 1 ]; then
  cx_rs_plaintext_clear() {
    rm -f "$1/env.merged" "$1/pass2/db.dump"
    return 1
  }
fi
HARNESS
  run env RS_CUT_CLEAR=1 bash "$engine/custodexa.sh" restore --revert --yes --lang en </dev/null
  [ "$status" = 1 ] && [ "$(rs_ext_flow_result)" = in_progress ] &&
    [ -f "$stage/missing-recordings.txt" ] && [ ! -f "$stage/env.merged" ] &&
    [ -f "$stage/files-tls/tls/privkey.pem" ] && [[ $output != *'Back on the safety backup'* ]] || { echo "$status $output"; return 1; }
  external_revert || return 1
  [[ $output == *'section 6 of "Backup and Restore"'* ]] || { echo "$output"; return 1; }
  [ "$(grep -cx 'psql import' "$DB/events")" = 2 ]
}

@test "restore external flow: repair a previously settled revert with an unchecked safety restore" {
  external_revert_sealed || return 1
  local parent stage
  parent=$(jq -r '."last_restore.staging"' "$ROOT/state.json")
  stage=$parent/revert
  # Simulate the old retry: the parent removed loose payload files and
  # recorded reverted, but never checked recordings or removed child trees.
  cat >>"$ROOT/releases/1.16.2/lib/cmd_restore.sh" <<'HARNESS'
if [ "${RS_OLD_EXIT:-}" = 1 ]; then
  cx_rs_finish_recordings() { :; }
  cx_rs_plaintext_clear() { find "$1" -type f \( -name db.dump -o -name env.bak -o -name env.merged -o -name '*.tar.gz' \) -delete; }
fi
HARNESS
  run env RS_OLD_EXIT=1 bash "$ROOT/releases/1.16.2/custodexa.sh" restore --revert --yes --lang en </dev/null
  [ "$status" = 0 ] && [ "$(rs_ext_flow_result)" = reverted ] && [ "$(cat "$stage/phase")" = done ] &&
    [ -d "$stage/files-audit" ] && [ ! -e "$stage/missing-recordings.txt" ] || { echo "$status $output"; return 1; }
  cp "$ROOT/state.json" "$BATS_TEST_TMPDIR/settled.json"
  : >"$DB/events"
  external_revert || return 1
  cmp "$ROOT/state.json" "$BATS_TEST_TMPDIR/settled.json"
  [ -f "$stage/missing-recordings.txt" ]
  grep -qx 'psql offsite' "$DB/events"
  ! grep -Eq '^(stop|up|psql import)$' "$DB/events" || return 1
}
