#!/usr/bin/env bats
# Threat (B): the drain gate passes without knowing the audit queue is empty. Records still in the
# backend's memory when it stops never reach the audit trail. The gate may only let the upgrade go
# on when the queue metric reads 0, or when the seal state is read (HTTP 200) as sealed and the
# backend has not unsealed since it started (no audit writer yet), or when no backend runs at all
# (nothing holds a queue). For a running backend, a queue that does not drain in
# time, a 403 from the source address limit, no answer, another status, an unreadable answer, an
# unseal earlier in this container's life, or an unsealed backend without the metric all stop the
# run with the services running and no stop issued. --yes changes none of this.
# After the stop, the same threat from the other side: a shutdown that ran out of time draining
# (the backend logs it), or an application connection still open on the database (an old backend
# elsewhere), stops the upgrade with the services left stopped and the command to start them again.

load helper
load install_host
load backup_host

setup() {
  backup_host ui
  export DG=$BATS_TEST_TMPDIR/dg
  mkdir -p "$DG"
  : >"$DG/events"
  printf 'true 0001-01-01T00:00:00Z\n' >"$DG/running"
  printf '2026-09-30T01:00:00.000000000Z\n' >"$DG/started"
  echo "0 false" >"$DG/exit"
  : >"$DG/logs.since"
  : >"$DG/logs.all"
  printf '0\n' >"$DG/conns"
  fake sleep ':'
  write_gate_hook
}

# The backend container, as the gate sees it:
#   $DG/metrics  one answer per read, "<http code|none> <depth|->"; the last one repeats
#   $DG/seal     "<http code|none> <state|->"
#   $DG/running  what inspect says of State.Running and State.FinishedAt ("" = no such container)
#   $DG/logs.since, $DG/logs.all   the log since StartedAt, and the whole log of the container
write_gate_hook() {
  cat >"$FAKE_DOCKER_REPLAY/hook" <<'HOOK'
#!/bin/bash
answer() { # <"code value"> <body when 200>
  local code=${1%% *}
  [ "$code" = none ] && exit 1
  printf '  HTTP/1.1 %s X\n' "$code" >&2
  [ "$code" = 200 ] || { echo "wget: server returned error: HTTP/1.1 $code X" >&2; exit 1; }
  printf '%s\n' "$2"
}
case $1 in
  exec)
    [ "$2" = custodexa-backend ] || exit 99
    # The production backend image has no shell (removed on purpose); only /bin/busybox is left.
    if [ "$3" = sh ] || [ "$3" = /bin/sh ]; then
      echo 'OCI runtime exec failed: exec failed: unable to start container process: exec: "'"$3"'": executable file not found in $PATH' >&2
      exit 127
    fi
    case ${*: -1} in
      /metrics)
        printf 'read\n' >>"$DG/reads"
        line=$(head -n 1 "$DG/metrics")
        [ "$(wc -l <"$DG/metrics")" -le 1 ] || sed -i 1d "$DG/metrics"
        v=${line#* }
        body='# TYPE custodexa_audit_queue_depth gauge'
        [ "$v" = - ] || body+=$'\n'"custodexa_audit_queue_depth $v"
        answer "$line" "$body" ;;
      /api/v1/seal/status)
        line=$(cat "$DG/seal")
        s=${line#* }
        # As the backend answers: keys in alphabetical order, the instance_guard object (with a
        # "state" of its own) before the seal state.
        body="{\"initialization_required\":false,\"instance_guard\":{\"state\":\"held\",\"peers\":0},\"state\":\"$s\"}"
        [ "$s" = - ] && body='<html>not json</html>'
        answer "$line" "$body" ;;
      *) exit 1 ;;
    esac
    exit 0 ;;
  container)
    [ -s "$DG/running" ] || exit 1
    case $* in
      *ExitCode*) echo "$(cat "$DG/exit") $(cat "$DG/started") false" ;;
      *StartedAt*) cat "$DG/started" ;;
      *) cat "$DG/running" ;;
    esac
    exit 0 ;;
  logs)
    case " $* " in
      *" --since $(cat "$DG/started") "*)
        if [ -f "$DG/logs.fragment" ]; then
          head -n 1 "$DG/logs.since" >&2
          cat "$DG/logs.fragment"
          tail -n +2 "$DG/logs.since" >&2
        else
          cat "$DG/logs.since" >&2
        fi
        [ ! -f "$DG/logs.stdout" ] || cat "$DG/logs.stdout"
        echo read >>"$DG/log.reads" ;;
      *) cat "$DG/logs.all" ;;
    esac
    [ ! -e "$DG/logs.rc" ] || exit 1
    exit 0 ;;
  compose)
    printf 'compose %s\n' "$*" >>"$DG/events"
    case " $* " in
      *" psql "*pg_stat_activity*) [ -e "$DG/conns.rc" ] && exit 1; cat "$DG/conns" ;;
      *" stop "*) [ -e "$DG/stop.rc" ] && exit 1 ;;
    esac
    exit 0 ;;
esac
exit 99
HOOK
  chmod +x "$FAKE_DOCKER_REPLAY/hook"
}

# refused_for <text>: the gate stopped the upgrade at step 4, named this cause, stopped nothing.
refused_for() {
  [ "$status" -ne 0 ] && [[ $output == "[FAIL]  4/13  "*"$1"* ]] || { echo "$output"; return 1; }
  no_stop
}

# gate <lang>: the gate as step 4 of 13, with --yes given.
gate() {
  run bash -c 'CX_LANG_FLAG=$1; . "$2/lib/common.sh"; cx_load_libs "$2"; . "$2/lib/backup_ref.sh"
    . "$2/lib/upgrade_output.sh"; . "$2/lib/drain_gate.sh"; CX_ROOT=$3 CX_YES=1; cx_dg_wait 4' _ "$1" "$SRC" "$ROOT"
}

no_stop() { ! grep -q ' stop \| down ' "$FAKE_DOCKER_LOG"; }

@test "the queue drains: the numbers as they fall, then OK with the time (two languages)" {
  for l in zh-TW en; do
    printf '%s\n' '200 214' '200 87' '200 87' '200 12' '200 0' >"$DG/metrics"
    clock 0 2 2 2 3
    gate "$l"
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    diff <(printf '%s\n' "$output") "$TESTS_DIR/snapshots/s13-drained.$l.txt" || return 1
  done
  # Empty at once: only the OK line.
  printf '200 0\n' >"$DG/metrics"
  clock 0 4
  gate zh-TW
  [ "$status" -eq 0 ] && [ "${#lines[@]}" -eq 1 ] || { echo "$output"; return 1; }
  [ "$output" = '[ OK ]  4/13  等稽核紀錄寫完（待寫入 0 筆）                 4 秒' ] || { echo "$output"; return 1; }
  no_stop
}

@test "the queue does not drain in 120 seconds: FAIL, the manual command, no stop" {
  for l in zh-TW en; do
    printf '200 1530\n' >"$DG/metrics"
    rm -f "$DG/reads"
    clock 0 60 61 999
    gate "$l"
    [ "$status" -eq 1 ] || { echo "$output"; return 1; }
    # Read at 0 and at 60 seconds; at 121 it gives up instead of reading again.
    [ "$(wc -l <"$DG/reads")" -eq 2 ] || { cat "$DG/reads"; return 1; }
    diff <(screen_of "$output" | sed -n '/^\[FAIL\]/,$p') "$TESTS_DIR/snapshots/s13-timeout.$l.txt" \
      || { echo "$output"; return 1; }
  done
  # Just under the limit it keeps reading.
  printf '%s\n' '200 1530' '200 1530' '200 0' >"$DG/metrics"
  clock 0 60 59 1
  gate en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  no_stop
}

@test "no metric, sealed and never unsealed since start: OK, nothing to wait for" {
  printf 'none -\n' >"$DG/metrics"
  for l in zh-TW en; do
    for s in sealed sealed-faulted unsealing; do
      printf '200 %s\n' "$s" >"$DG/seal"
      gate "$l"
      [ "$status" -eq 0 ] || { echo "$s: $output"; return 1; }
      diff <(printf '%s\n' "$output") "$TESTS_DIR/snapshots/s13-sealed.$l.txt" || return 1
    done
  done
  # An unseal logged by an earlier life of the container does not count.
  printf '%s\n' '[Seal] 已解封並換上完整路由（generation=1）' >"$DG/logs.all"
  printf '200 sealed\n' >"$DG/seal"
  gate en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  no_stop
}

@test "every unknown state stops the run with nothing changed and no stop, --yes or not" {
  unknown() { # <label>
    gate "$1"
    [ "$status" -eq 1 ] || { echo "$2 passed the gate: $output"; return 1; }
    diff <(screen_of "$output") "$TESTS_DIR/snapshots/s13-unknown.$1.txt" || { echo "$2"; return 1; }
    no_stop || { echo "$2 stopped something"; return 1; }
  }
  printf 'none -\n' >"$DG/metrics"
  printf '403 -\n' >"$DG/seal"
  unknown zh-TW "403 from the source address limit" || return 1
  unknown en "403 from the source address limit" || return 1
  printf 'none -\n' >"$DG/seal"
  unknown en "no answer" || return 1
  printf '500 sealed\n' >"$DG/seal"
  unknown en "HTTP 500" || return 1
  printf '200 -\n' >"$DG/seal"
  unknown en "an answer that does not parse" || return 1
  printf '200 unsealed\n' >"$DG/seal"
  unknown en "unsealed without the metric" || return 1
  printf '403 -\n' >"$DG/metrics"
  printf '200 -\n' >"$DG/seal"
  unknown en "the metric refused, sealed state unreadable" || return 1
  printf '200 junk\n' >"$DG/metrics"
  printf '403 -\n' >"$DG/seal"
  unknown en "a metric value that is not a number" || return 1
  [ ! -s "$DG/events" ]
}

@test "sealed, but the backend log cannot be read: stopped, whatever options the caller runs with" {
  printf '403 -\n' >"$DG/metrics"
  printf '200 sealed\n' >"$DG/seal"
  printf 'configured logging driver does not support reading\n' >"$DG/logs.since"
  # The same answers with a log that can be read go on.
  gate en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  : >"$DG/logs.rc"
  # gate runs without pipefail, which the exit code of the log must not depend on.
  gate en
  refused_for "The backend log could not be read"
}

@test "sealed, but unsealed earlier since the backend started: stopped, whether the seal is healthy or not" {
  local s
  printf 'none -\n' >"$DG/metrics"
  printf '%s\n' '[Seal] 已解封並換上完整路由（generation=1）' >"$DG/logs.since"
  for s in sealed sealed-faulted unsealing; do
    printf '200 %s\n' "$s" >"$DG/seal"
    gate en
    refused_for "The system was unsealed and then sealed again" || { echo "$s"; return 1; }
  done
}

@test "a cause found earlier is not named for a later state that could not be read" {
  # One shell, as the script runs: first a log that cannot be read, then a refused seal state.
  run bash -c 'CX_LANG_FLAG=en; . "$1/lib/common.sh"; cx_load_libs "$1"; . "$1/lib/backup_ref.sh"
    . "$1/lib/upgrade_output.sh"; . "$1/lib/drain_gate.sh"; CX_ROOT=$2
    printf "none -\n" >"$DG/metrics"; printf "200 sealed\n" >"$DG/seal"; : >"$DG/logs.rc"
    cx_dg_wait 4 >/dev/null; printf "403 -\n" >"$DG/seal"; cx_dg_wait 4' _ "$SRC" "$ROOT"
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  diff <(screen_of "$output") "$TESTS_DIR/snapshots/s13-unknown.en.txt"
}

@test "the metric turns unreadable while draining: stopped, not passed" {
  printf '%s\n' '200 40' '403 -' >"$DG/metrics"
  printf '200 unsealed\n' >"$DG/seal"
  clock 0 2 2
  gate en
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  [[ $output == *"[FAIL]  4/13  Wait for audit records to be written: cannot confirm"* ]] || { echo "$output"; return 1; }
  no_stop
}

@test "backend stopped (SKIP) or not there (WARN): nothing in memory, go on; the token never shown or logged" {
  printf 'false 2026-09-30T02:00:00Z\n' >"$DG/running"
  gate en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [[ $output == "[SKIP]  4/13  Wait for audit records to be written: the backend is not"* ]] || { echo "$output"; return 1; }
  # No backend container at all: no backend holds a queue either; a warning, and the run goes on.
  : >"$DG/running"
  gate en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [[ $output == "[WARN]  4/13  Wait for audit records to be written: the backend is not"* ]] || { echo "$output"; return 1; }
  no_stop || return 1
  # With METRICS_TOKEN set, the manual command carries a placeholder, never the value.
  printf '%s\n' 'METRICS_TOKEN=metrics-token-test-value-0004' >>"$ROOT/.env"
  printf 'true 0001-01-01T00:00:00Z\n' >"$DG/running"
  printf '200 9\n' >"$DG/metrics"
  clock 0 130 999
  gate en
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  [[ $output == *'wget -qO- --header="Authorization: Bearer <token>" http://localhost:8080/metrics'* ]] || { echo "$output"; return 1; }
  [[ $output != *metrics-token-test-value-0004* ]] || return 1
  ! grep -q metrics-token-test-value-0004 "$FAKE_DOCKER_LOG"
}

# ---------- after the gate: the stop, and the old version gone ----------

# stop_steps <lang>: steps 5 and 6 of this deployment.
stop_steps() {
  run bash -c 'CX_LANG_FLAG=$1; . "$2/lib/common.sh"; cx_load_libs "$2"; . "$2/lib/backup.sh"
    . "$2/lib/backup_ref.sh"; . "$2/lib/upgrade_output.sh"; . "$2/lib/stop_check.sh"
    CX_ROOT=$3 CX_UP_KIND=package CX_OVERLAYS=""
    cx_bk_vars
    CX_LOG_FILE="$DG/check.log"
    cx_up_stop 5 && cx_up_gone 6' _ "$1" "$SRC" "$ROOT"
}

DRAIN_LINE='2026/09/30 02:15:30 稽核佇列排空逾時：37 列未確認落地（已降級寫檔 30 列、worker 持有中未回報 5 列、確定遺失 2 列）'

@test "stop and check: both OK; the stop is backend, guacd and frontend only, postgres stays" {
  clock 0 11
  stop_steps zh-TW
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  diff <(printf '%s\n' "$output") - <<'SCREEN' || return 1
[ OK ]  5/13  停止服務（資料庫保持運作）                    11 秒
[ OK ]  6/13  確認舊版已完全停止（資料庫連線 0）
SCREEN
  grep -q "compose -p custodexa --project-directory $ROOT -f $ROOT/current/compose.yml stop backend guacd frontend" \
    "$FAKE_DOCKER_LOG" || { cat "$FAKE_DOCKER_LOG"; return 1; }
  ! grep -q ' stop .*postgres\| down ' "$FAKE_DOCKER_LOG"
}

@test "the shutdown ran out of time draining: FAIL with the counts and the fallback folder, how to start again" {
  printf '%s\n' "$DRAIN_LINE" >"$DG/logs.since"
  clock 0 11
  stop_steps en
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  diff <(screen_of "$output") - <<'SCREEN' || return 1
[FAIL]  5/13  Stop the services: not all audit records were written to the
              database within the shutdown limit
  37 not confirmed written (30 moved to the fallback file, 5 still
  being handled, 2 lost)
  The fallback file is in /opt/custodexa/data/audit/. The upgrade
  stopped here; the services stay stopped and nothing else was
  changed. Check these records before starting the old version again.
  To start the old version again:
    sudo docker compose -p custodexa --project-directory /opt/custodexa -f /opt/custodexa/current/compose.yml \
      start backend guacd frontend
    sudo /opt/custodexa/custodexa.sh status --lang en
SCREEN
  # Only the log of the run that just ended counts: an older line is not this stop's.
  : >"$DG/logs.since"
  printf '%s\n' "$DRAIN_LINE" >"$DG/logs.all"
  stop_steps en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
}

@test "an application connection left, or the count unreadable: FAIL, services left stopped" {
  printf '1\n' >"$DG/conns"
  stop_steps zh-TW
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  [[ $output == *"[FAIL]  6/13  舊版停止後，應用帳號在資料庫仍有 1 條連線"* ]] || { echo "$output"; return 1; }
  [[ $output == *"AND pid <> pg_backend_pid()"* && $output == *"  start backend guacd frontend"* ]] || { echo "$output"; return 1; }
  touch "$DG/conns.rc"
  stop_steps en
  [ "$status" -eq 1 ] && [[ $output == *"[FAIL]  6/13  The connections of the application account could not be read"* ]] \
    || { echo "$output"; return 1; }
  ! grep -q ' start \| up ' "$FAKE_DOCKER_LOG"
}

@test "stop accepts only four confirmed zero counts and logs the exception" {
  local zero='稽核佇列排空逾時：0 列未確認落地（已降級寫檔 0 列、worker 持有中未回報 0 列、確定遺失 0 列）'
  clock 0 11
  printf '%s\n' "$zero" >"$DG/logs.since"
  stop_steps en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  grep -F "$zero" "$DG/check.log"
}

@test "stop refuses each nonzero count, malformed counts and a loss before a zero line" {
  local zero='稽核佇列排空逾時：0 列未確認落地（已降級寫檔 0 列、worker 持有中未回報 0 列、確定遺失 0 列）' line
  for line in "${zero/：0/：10}" "${zero/寫檔 0/寫檔 1}" "${zero/回報 0/回報 2}" "${zero/遺失 0/遺失 3}" "${zero/：0/：x0}" "${zero/遺失 0/遺失 ?}" "$DRAIN_LINE"$'\n'"$zero"; do
    clock 0 11
    printf '%s\n' "$line" >"$DG/logs.since"
    stop_steps en
    [ "$status" -eq 1 ] || { echo "$line $output"; return 1; }
    [[ $output == *"audit"* ]] || return 1
  done
}

drain_begin='2026/12/25 19:08:50 收到關閉訊號，開始優雅關閉...'
drain_empty='2026/12/25 19:08:55 警告: 稽核佇列排空逾時：0 列未確認落地（已降級寫檔 0 列、worker 持有中未回報 0 列、確定遺失 0 列）'
drain_abort='2026/12/25 19:08:55 Worker 2: 排空期限已到，停止取列（本輪已排空 10 列；手上 0 列未寫庫，其中 0 列已降級寫檔）'
drain_batch='2026/12/25 19:08:51 Worker 1: 批次寫入失敗（10 條），逐列隔離後 8 條入庫、2 條仍失敗；錯誤: test sink unavailable'

check_shutdown() {
  local expected=$1
  shift
  printf '%s\n' "$@" >"$DG/logs.since"
  clock 0 11
  stop_steps en
  [ "$status" -eq "$expected" ] || { cat "$DG/logs.since"; echo "$output"; return 1; }
  if [ "$expected" = 1 ]; then
    [[ $output == *"not all audit records"* ]] || return 1
    [[ $output != *"test sink unavailable"* ]] || return 1
  fi
}

@test "old backend: empty hands and successful retries allow a zero timeout" {
  check_shutdown 0 "$drain_begin" "${drain_batch/8 條入庫、2/10 條入庫、0}" "$drain_abort" "$drain_empty"
}

@test "old backend: a worker holding three rows overrides a zero timeout even after the report" {
  check_shutdown 1 "$drain_begin" "$drain_empty" "${drain_abort/手上 0/手上 3}"
}

@test "old backend: two failed retries during shutdown override a zero timeout" {
  check_shutdown 1 "$drain_begin" "$drain_batch" "$drain_empty"
  check_shutdown 1 "$drain_begin" "${drain_batch/Worker 1/Worker -1}" "$drain_empty"
}

@test "old backend: failures before shutdown do not block" {
  check_shutdown 0 "$drain_batch" "$drain_begin" "$drain_empty"
}

@test "shutdown evidence: failed rows block even when the queue drained in time" {
  check_shutdown 1 "$drain_begin" "$drain_batch" '稽核日誌服務已優雅關閉，佇列已排空'
}

@test "old backend: unparseable worker counts block a zero timeout" {
  local line
  for line in "${drain_abort/手上 0/手上 ?}" "${drain_abort/其中 0/其中 x}" "${drain_batch/2 條仍/? 條仍}" "${drain_batch/8 條入庫/X 條入庫}"; do
    check_shutdown 1 "$drain_begin" "$line" "$drain_empty" || return 1
  done
}

@test "old backend: overflow and unfinished flush during shutdown block a zero timeout" {
  local line
  for line in \
    '警告: 稽核日誌 channel 滿載且檔案降級已關閉，本筆日誌丟棄' \
    '警告: 稽核日誌 channel 滿載，降級至檔案備份' \
    '警告: 收回金鑰材料前寫出稽核佇列失敗: 稽核佇列寫出未在期限內完成: context deadline exceeded' \
    '錯誤: 寫入 fallback 檔案失敗: test sink unavailable' \
    '錯誤: 稽核列逐列重試仍失敗（GET /example，status=403）: test sink unavailable'; do
    check_shutdown 1 "$drain_begin" "2026/12/25 19:08:51 $line" "$drain_empty" || return 1
  done
}

drain_end='2026/12/25 19:08:56 伺服器關閉過程有未完成項目，以非零碼結束'

@test "shutdown evidence: forced exit, OOM and incomplete status stop the upgrade" {
  local info
  for info in '137 false' '0 true' '143 false' '2 false' '1 false' '0 unknown'; do
    echo "$info" >"$DG/exit"
    clock 0 11
    stop_steps en
    [ "$status" -eq 1 ] || { echo "$info $output"; return 1; }
  done
}

@test "shutdown evidence: exit one needs the final line and still checks for lost rows" {
  echo '1 false' >"$DG/exit"
  check_shutdown 0 "$drain_begin" "$drain_empty" "$drain_end"
  check_shutdown 1 "$drain_begin" "$drain_end" "$drain_batch"
}

@test "shutdown evidence: unreadable or partial docker logs block with the existing explanation" {
  touch "$DG/logs.rc"
  local line
  for line in '' "$drain_empty"; do
    printf '%s\n' "$line" >"$DG/logs.since"
    clock 0 11
    stop_steps en
    [ "$status" -eq 1 ] && [[ $output == *'backend log could not be read'* ]] || { echo "$output"; return 1; }
  done
}

@test "shutdown evidence: synchronous audit has no queue report" {
  check_shutdown 0 "$drain_begin" '伺服器已優雅關閉'
}

@test "shutdown evidence: still sealed since startup" {
  check_shutdown 0 '[Seal] KEK_PROVIDER=local：已封存啟動，段 2 延後至解封' "$drain_begin" '伺服器已優雅關閉'
}

@test "shutdown evidence: notification timeout alone is not an audit failure" {
  check_shutdown 0 "$drain_begin" '[NotificationOutbox] 關機排空逾時，未完成的列保留於資料庫待重啟續送'
}

@test "shutdown evidence: an already stopped backend can resume" {
  echo 'false 2026-09-30T02:16:13.123456789Z' >"$DG/running"
  gate en
  [ "$status" -eq 0 ]
  check_shutdown 0 "$drain_begin" '伺服器已優雅關閉'
}

@test "shutdown evidence: starting the old services and stopping cleanly clears the last failure" {
  clock 0 11
  echo '137 false' >"$DG/exit"
  stop_steps en
  [ "$status" -eq 1 ] && [[ $output == *'start backend guacd frontend'* ]] || return 1
  docker compose start backend guacd frontend
  echo '0 false' >"$DG/exit"
  echo '2026-09-30T03:00:00Z' >"$DG/started"
  printf '%s\n' "$drain_begin" "$drain_batch" >"$DG/logs.all"
  check_shutdown 0 "$drain_begin" '伺服器已優雅關閉'
}

audit_path='2026/12/25 19:08:51 [Audit] Worker 1 接收日誌：demo /example/'
gin_path='[GIN] 2026/12/25 - 19:08:51 | 200 | 1ms | 192.0.2.1 | GET "/example/"'
startup_text='Custodexa 後端服務啟動成功'
completed_text='伺服器關閉過程有未完成項目，以非零碼結束'

@test "request text: startup words do not change the current shutdown" {
  local prefix
  for prefix in "$audit_path" "$gin_path"; do
    check_shutdown 1 "$drain_begin" "$prefix$startup_text" "$drain_batch" || return 1
  done
}

@test "request text: access and audit fields cannot confirm exit one" {
  local prefix
  echo '1 false' >"$DG/exit"
  for prefix in "$audit_path" "$gin_path"; do
    printf '%s\n' "$drain_begin" "$prefix$completed_text" >"$DG/logs.since"
    clock 0 11
    stop_steps en
    [ "$status" -eq 1 ] || return 1
  done
}

@test "request text: audit and access fields are not write failures" {
  local prefix
  for prefix in "$audit_path" "$gin_path" '2026/12/25 19:08:51 [SystemAlert] 通道 2（'; do
    check_shutdown 0 "$drain_begin" "${prefix}稽核日誌 channel 滿載" "${prefix}稽核佇列排空逾時" "${prefix}排空期限已到，停止取列" || return 1
  done
}

@test "request text: a multiline path does not reset shutdown" {
  check_shutdown 1 "$drain_begin" "$audit_path"$'\n'"2026/12/25 19:08:52 $startup_text" "$drain_batch"
}

@test "request text: a completion line without a shutdown step is insufficient" {
  echo '1 false' >"$DG/exit"
  local lines
  for lines in "$drain_begin"$'\n'"$audit_path"$'\n'"$drain_end" "$audit_path"$'\n'"$drain_end" "$drain_begin"$'\n'"$drain_end"$'\n2026/12/25 19:08:56 服務中斷（:8080）: stopped'; do
    printf '%s\n' "$lines" >"$DG/logs.since"
    clock 0 11
    stop_steps en
    [ "$status" -eq 1 ] || return 1
  done
}

@test "request text: retain the server warning and joined resource errors" {
  local line
  for line in '2026/12/25 19:08:55 警告: ' '2026/12/25 19:08:55 收束步驟 "段 2 資源" 未乾淨完成: seal: 釋放 "auditService" 失敗: ' 'seal: 釋放 "auditService" 失敗: '; do
    check_shutdown 1 "$drain_begin" "$line${DRAIN_LINE#*02:15:30 }" || return 1
  done
}

@test "request text: a listener shutdown error can confirm a nonzero exit without a queue" {
  echo '1 false' >"$DG/exit"
  check_shutdown 0 "$drain_begin" '2026/12/25 19:08:55 收束步驟 "主監聽" 未乾淨完成: context deadline exceeded' "$drain_end"
}

drain_step='2026/12/25 19:08:55 收束步驟 "主監聽" 未乾淨完成: context deadline exceeded'

incomplete_shutdown() {
  echo '1 false' >"$DG/exit"
  printf '%s\n' "$@" >"$DG/logs.since"
  clock 0 11
  stop_steps en
  [ "$status" -eq 1 ] && [[ $output == *'Stopping the services failed'* ]]
}

@test "exit one: a later database query on stdout does not invalidate completion" {
  echo '1 false' >"$DG/exit"
  printf '%s\n' $'\r' '2026/12/25 19:08:56 /app/internal/modules/policy/security_policy_service.go:1113 record not found' \
    '[4243.605ms] [rows:0] SELECT * FROM "security_policies"' >"$DG/logs.stdout"
  check_shutdown 0 "$drain_begin" "$drain_step" "$drain_end"
}

@test "exit one: later background messages on stderr do not invalidate completion" {
  echo '1 false' >"$DG/exit"
  check_shutdown 0 "$drain_begin" "$drain_step" "$drain_end" '2026/12/25 19:08:56 [NotificationOutbox] context canceled'
}

@test "exit one: stdout cannot supply the terminal line" {
  echo "$drain_end" >"$DG/logs.stdout"
  incomplete_shutdown "$drain_begin" "$drain_step"
}

@test "exit one: stdout cannot supply the signal, step or timeout" {
  echo "$drain_begin" >"$DG/logs.stdout"
  incomplete_shutdown "$drain_step" "$drain_end" || return 1
  printf '%s\n' "$drain_step" "$drain_empty" >"$DG/logs.stdout"
  incomplete_shutdown "$drain_begin" "$drain_end"
}

@test "exit one: completion and audit checks share one read" {
  echo '1 false' >"$DG/exit"
  check_shutdown 0 "$drain_begin" "$drain_step" "$drain_end" || return 1
  [ "$(wc -l <"$DG/log.reads")" -eq 1 ]
}

@test "exit one: the failed step needs a timestamp" {
  incomplete_shutdown "$drain_begin" "${drain_step#*19:08:55 }" "$drain_end"
}

@test "exit one: the terminal line needs a timestamp" {
  incomplete_shutdown "$drain_begin" "$drain_step" "$completed_text"
}

@test "exit one: a timeout and terminal line without a shutdown signal are insufficient" {
  incomplete_shutdown "$drain_empty" "$drain_end"
}

@test "exit one: the failure must precede completion and follow the signal" {
  incomplete_shutdown "$drain_begin" "$drain_end" "$drain_step" || return 1
  incomplete_shutdown "$drain_step" "$drain_begin" "$drain_end"
}

@test "shutdown evidence: a repeated signal cannot erase a failed write" {
  check_shutdown 1 "$drain_begin" "$drain_batch" "$drain_begin" "$drain_empty"
}

@test "shutdown evidence: a warning quoted inside another message is ordinary text" {
  check_shutdown 0 "$drain_begin" '2026/12/25 19:08:51 [SystemAlert] 通道 2（警告: 稽核日誌 channel 滿載，降級至檔案備份）'
}

@test "exit one: only stderr reports failed writes after completion" {
  echo '1 false' >"$DG/exit"
  check_shutdown 1 "$drain_begin" "$drain_step" "$drain_end" "$drain_batch" || return 1
  echo "$drain_batch" >"$DG/logs.stdout"
  check_shutdown 0 "$drain_begin" "$drain_step" "$drain_end"
}

resource_step='2026/12/25 19:08:55 收束步驟 "段 2 資源" 未乾淨完成: '
session_error='seal: 釋放 "sessionFiles" 失敗: context deadline exceeded'
audit_error='seal: 釋放 "auditService" 失敗: context canceled'

@test "shutdown evidence: an unterminated SQL fragment cannot hide a failed batch" {
  printf 'INSERT INTO audit_logs VALUES (%016384d' 1 >"$DG/logs.fragment"
  check_shutdown 1 "$drain_begin" "$drain_batch"
}

@test "exit one: a resource deadline without individual releases blocks shutdown" {
  incomplete_shutdown "$drain_begin" "${resource_step}context deadline exceeded" "$drain_end" || return 1
  incomplete_shutdown "$drain_begin" "$drain_step" "${resource_step}context deadline exceeded" "$drain_empty" "$drain_end"
}

@test "exit one: a resource error must start with a named release" {
  local err
  for err in "context: $session_error" 'seal: 釋放 "" 失敗: context deadline exceeded' 'seal: 釋放 "other" 時 panic: stopped'; do
    incomplete_shutdown "$drain_begin" "$resource_step$err" "$drain_end" || return 1
  done
}

@test "exit one: an audit release error other than a drain timeout blocks shutdown" {
  incomplete_shutdown "$drain_begin" "$resource_step$audit_error" "$drain_end"
}

@test "exit one: a joined audit error or panic overrides a session release" {
  incomplete_shutdown "$drain_begin" "$resource_step$session_error" "$audit_error" "$drain_end" || return 1
  incomplete_shutdown "$drain_begin" "$resource_step$session_error" 'seal: 釋放 "auditService" 時 panic: stopped' "$drain_end"
}

@test "exit one: session release and confirmed audit timeouts allow shutdown" {
  echo '1 false' >"$DG/exit"
  local timeout="seal: 釋放 \"auditService\" 失敗: ${drain_empty#*警告: }"
  check_shutdown 0 "$drain_begin" "$resource_step$session_error" "$drain_end" || return 1
  check_shutdown 0 "$drain_begin" "$resource_step$timeout" "$drain_end" || return 1
  check_shutdown 0 "$drain_begin" "$resource_step$session_error" "$timeout" "$drain_end"
}
