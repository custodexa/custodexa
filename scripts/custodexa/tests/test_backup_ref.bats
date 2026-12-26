#!/usr/bin/env bats
# Threat (A): a backup that is not what it claims. The stopped backup must stop the services before
# it copies anything, stop before stopping anything when the space is short, leave no backup file
# when it failed, keep secrets out of the log, and keep the backup private. A backup of the
# operator's own (--backup-ref) must be taken after the services stopped; one taken earlier misses
# the last writes and is refused.

load helper
load install_host
load backup_host

BK_FILE_NAME=custodexa-backup-1.13.0-20260930-101502.tar

setup() {
  backup_host ui
  # database 17.4 GB; recordings, audit and tls/ are a few KB (real du): a file of 17.4 GB, which
  # needs 35.8 GB (the database again while tar adds it, and 1 GB).
  printf '%s\n' 18683107737 >"$DB/size"
  printf '%s\n' 18690000000 >"$DB/du.$(printf '%s' "$ROOT/backups/$BK_FILE_NAME" | tr / -)"
  # stop 11s, database 1m 40s, audit 2s, settings (no time), start 41s, check 38s, file 3m 12s
  clock 0 11 0 100 0 2 0 0 41 0 38 0 192
}

@test "backup: the screen and the order of the steps match the reviewed text (three languages)" {
  for l in zh-TW en ja; do
    rm -rf "$ROOT/backups" "$ROOT/logs"
    : >"$DB/events"
    clock 0 11 0 100 0 2 0 0 41 0 38 0 192
    backup_run "$l" --yes
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    diff <(screen_of "$output") "$TESTS_DIR/snapshots/s17.$l.txt" || { echo "screen differs: $l"; return 1; }
  done
  # The order of the stopped-backup procedure: stop, dump, files, settings, start, check, then the
  # single file built and read back once, its checksum file put in place before it.
  grep -v '^psql' "$DB/events" >"$BATS_TEST_TMPDIR/order"
  diff "$BATS_TEST_TMPDIR/order" - <<'EOF'
stop backend guacd frontend
pg_dump
pg_dump_version
tar -czf audit.tar.gz
tar -czf tls.tar.gz
start backend guacd frontend
health
pg_restore
tar -tzf audit.tar.gz
tar -tzf tls.tar.gz
tar pack custodexa-backup-1.13.0-20260930-101502.tar
tar readback
ln custodexa-backup-1.13.0-20260930-101502.tar.sha256
ln custodexa-backup-1.13.0-20260930-101502.tar
EOF
}

@test "backup: a backup that cannot be read is failed and makes no file" {
  printf '1\n' >"$DB/pg_restore.rc"
  backup_run en --yes
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  [[ $output == *"[FAIL] 6/7  Check each part can be read"* ]] || { echo "$output"; return 1; }
  [ -d "$ROOT/backups/.partial-20260930-101502" ] || return 1
  [ ! -e "$ROOT/backups/.partial-20260930-101502/SHA256SUMS" ] || return 1
  [ ! -e "$ROOT/backups/$BK_FILE_NAME" ] && [ ! -e "$ROOT/backups/$BK_FILE_NAME.sha256" ]
}

# This case asserted that the script never backs up an external database. It now does, with a
# PostgreSQL client of the release; a deployment that has no client recorded is refused before
# anything stops (test_portable_backup_external.bats holds the rest).
@test "backup: an external database without its client images is refused before any service is stopped (exit 3)" {
  sed -i 's/"current.overlays": ""/"current.overlays": "external-database"/' "$ROOT/state.json"
  backup_run en --yes
  [ "$status" -eq 3 ] || { echo "$output"; return 1; }
  [[ $output == *"[FAIL] This host does not have the export tool images for the external"* ]] || { echo "$output"; return 1; }
  [ ! -s "$DB/events" ] && [ ! -e "$ROOT/backups" ]
}

# up_take: the backup steps of upgrade step 7 on this deployment, at library level (the services
# are taken as stopped by the upgrade): the portable file with state.json and the snapshot in it.
# SEEN gets "<mark> <n>/<total> <step>;" per step.
up_take() {
  bk_libs || return 1
  CX_DIR=$ROOT/current
  cx_log_open upgrade
  cx_state_load "$ROOT/state.json"
  CX_OVERLAYS=""
  cx_pb_versions && cx_pb_kek_mode && cx_pb_parts && cx_bk_estimate || return 1
  CX_PB_TRIGGER=upgrade CX_PB_STATE=1 CX_PB_WITH_REC=1 CX_PB_ENC=0
  CX_PB_CREATED_AT=$(date '+%Y-%m-%dT%H:%M:%S%z')
  cx_pb_open || return 1
  (umask 077 && cp "$ROOT/state.json" "$CX_BK_DIR/state.json") || return 1
  cx_snap_take "$CX_BK_DIR/snapshot.txt" "$BK_JWT" || return 1
  SEEN=""
  cb() { SEEN+="$1 $2/$3 $4;"; }
  cx_bk_take upgrade cb
}

# Rewritten with the portable file: within an upgrade the backup was a folder of
# four steps; it is the same portable file as the backup command's now, without its stop and start.
@test "backup within an upgrade: no stop or start of its own (the upgrade stopped them), no record (5 steps, one file)" {
  up_take || { echo "$SEEN"; return 1; }
  [ "$SEEN" = "OK 1/5 db;OK 2/5 files;OK 3/5 conf;OK 4/5 verify;OK 5/5 pack;" ] || { echo "$SEEN"; return 1; }
  if grep -q '^start\|^stop' "$DB/events"; then echo "stopped or started within an upgrade"; return 1; fi
  if grep -q '"last_backup.file"' "$ROOT/state.json"; then echo "recorded by the backup, not the upgrade"; return 1; fi
  BK_FILE=$CX_PB_FINAL
  [ -f "$BK_FILE" ] && (cd "$ROOT/backups" && /usr/bin/sha256sum -c --quiet "$CX_PB_NAME.sha256") || return 1
  [ "$(bk_mf trigger)" = upgrade ] && [ "$(bk_mf contents.state)" = true ] && [ "$(bk_mf contents.recordings)" = true ] \
    && [ "$(bk_mf encryption.enabled)" = false ] || return 1
  cmp "$ROOT/state.json" <(bk_member state.json) || return 1
  # tls/ of the deployment is packed and checked.
  /usr/bin/tar -tf "$BK_FILE" | grep -qx tls.tar.gz && [ "$(bk_mf contents.tls)" = true ] || return 1
  grep -qx 'tar -tzf tls.tar.gz' "$DB/events" || { cat "$DB/events"; return 1; }
}

# With tls/ is the test above.
@test "backup within an upgrade: without tls/ (own ingress) the file is complete without it" {
  local has
  for has in 0; do
    rm -rf "$ROOT/backups"
    [ "$has" = 1 ] || rm -rf "$ROOT/tls"
    : >"$DB/events"
    up_take || { echo "[$has] $SEEN"; return 1; }
    [ "$SEEN" = "OK 1/5 db;OK 2/5 files;OK 3/5 conf;OK 4/5 verify;OK 5/5 pack;" ] || { echo "[$has] $SEEN"; return 1; }
    BK_FILE=$CX_PB_FINAL
    if [ "$has" = 1 ]; then
      /usr/bin/tar -tf "$BK_FILE" | grep -qx tls.tar.gz && [ "$(bk_mf contents.tls)" = true ] || return 1
      grep -qx 'tar -tzf tls.tar.gz' "$DB/events" || { cat "$DB/events"; return 1; }
    else
      ! /usr/bin/tar -tf "$BK_FILE" | grep -q tls || return 1
      [ "$(bk_mf contents.tls)" = false ] || return 1
      grep -q 'CHECK tls=absent' "$CX_LOG_FILE" || { cat "$CX_LOG_FILE"; return 1; }
    fi
  done
}

# ---- the operator's own backup ----

# own_setup: the backend stopped at 02:16:13 UTC; the library loaded as the upgrade loads it.
own_setup() {
  export TZ=UTC
  load_lib
  # shellcheck disable=SC1091
  . "$SRC/lib/backup_ref.sh"
  export CX_ROOT=$ROOT
  docker_says container_inspect 'false 2026-09-30T02:16:13.123456789Z'
  backup_exit "0 false"
  cx_br_set_stop 2026-09-30T02:16:13.123456789Z
}

# with_answers <lang> <answer>...: the terminal as the operator saw it: each answer typed after its
# question (the tests have no terminal to echo the input).
with_answers() {
  local out=$output l=$1 p a i=0
  shift
  local -a ps=()
  # The questions in turn (the choice first), as cx_msg prints them in that language.
  mapfile -d '' ps < <(CX_LANG_FLAG=$l bash -c '. "$1/lib/common.sh"; cx_load_libs "$1"
    for k in br_choose br_ask_ref br_ask_time br_ask_restore br_ask_yes; do m=$(cx_msg "$k"); printf "%s\0" "$m"; done' _ "$SRC")
  [ "${#ps[@]}" -eq 5 ] || return 1
  for a in "$@"; do
    p=${ps[i]}
    i=$((i + 1))
    [ "$p" = "${ps[0]}" ] || p=${p//$'\n'/$'\n'  }
    out=${out/"$p"/"$p$a"$'\n'}
  done
  printf '%s\n' "${out%$'\n'}" | sed "s#$ROOT#/opt/custodexa#g"
}

own_interactive() { # <lang> <answers as lines>: choose, then the questions
  run bash -c 'CX_LANG_FLAG="" LANG=$1; . "$2/lib/common.sh"; cx_load_libs "$2"; . "$2/lib/backup_ref.sh"
    cx_br_set_stop 2026-09-30T02:16:13Z
    cx_br_choose "18.4 GB" 12 0 && [ "$CX_BR_CHOICE" = 2 ] && cx_br_interactive 02:16:02 0' _ "$1" "$SRC" <<<"$2"
}

@test "own backup, interactive: the reviewed screen word for word (zh-TW, en)" {
  own_setup
  own_interactive zh-TW $'2\nvm-snap-custodexa-20260930-0218\n2026-09-30 02:18\n虛擬化平台操作手冊 第 4 章\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  diff <(with_answers zh-TW 2 vm-snap-custodexa-20260930-0218 '2026-09-30 02:18' '虛擬化平台操作手冊 第 4 章' yes) \
    "$TESTS_DIR/snapshots/s09.zh-TW.txt" || return 1
  own_interactive en $'2\nvm-snap-custodexa-20260930-0218\n2026-09-30 02:18\nVirtualization platform manual, chapter 4\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  diff <(with_answers en 2 vm-snap-custodexa-20260930-0218 '2026-09-30 02:18' 'Virtualization platform manual, chapter 4' yes) \
    "$TESTS_DIR/snapshots/s09.en.txt"
}

@test "own backup, interactive: a deployment without tls/ (own ingress) gets no certificates folder on the list" {
  own_setup
  rm -rf "$ROOT/tls"
  own_interactive en $'2\nsnap\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  diff <(printf '%s\n' "$output" | sed -n '/^  The snapshot must include$/,/^$/p' | sed "s#$ROOT#/opt/custodexa#g") - <<'EOF' || return 1
  The snapshot must include
    Data folder      /opt/custodexa/data (database, recordings,
                     audit files)
    Settings file    /opt/custodexa/.env

EOF
  # A tls/ that is a link still counts, as tar would take it.
  ln -s /nonexistent "$ROOT/tls"
  own_interactive en $'2\nsnap\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [[ $output == *"    Certificates     $ROOT/tls/"* ]] || { echo "$output"; return 1; }
}

# own_head: the screen from the choice to the list heading, the root shown as /opt/custodexa and
# the space after the unanswered prompt dropped.
own_head() {
  printf '%s\n' "$output" | sed -n '1,/^  \(The snapshot must include\|快照必須包含\|スナップショットに含めるもの\)$/p' \
    | sed -e "s#$ROOT#/opt/custodexa#g" -e 's/ *$//'
}

@test "own backup, interactive: without tls/ (own ingress) the choice and the paragraph name no certificates, word for word; with tls/ they do" {
  own_setup
  rm -rf "$ROOT/tls"
  own_interactive en $'2\nsnap\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  diff <(own_head) - <<'EOF' || return 1
[ ?? ] Backup before the upgrade

  [1] Let the script make a full backup (recommended)
      Database, recordings, audit files, settings.
      About 18.4 GB, roughly 12 minutes
  [2] Use my own backup
      For example a virtual machine or storage snapshot

Choose [1/2]:
[WARN] You chose to use your own backup

  All audit records were confirmed written at 02:16:02 and the
  services stopped at 02:16:13. Take the snapshot now. It must start
  after the services stop, and cover the data folder and .env in
  the same restorable backup.

  The snapshot must include
EOF
  # No word for certificates anywhere on the screen.
  [[ $output != *ertificate* ]] || { echo "en, no tls/: $output"; return 1; }
  own_interactive zh-TW $'2\nsnap\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  diff <(own_head) - <<'EOF' || return 1
[ ?? ] 升級前備份

  [1] 由腳本做完整備份（建議）
      資料庫、錄影、稽核檔、設定檔。預估 18.4 GB，約 12 分鐘
  [2] 我要用自己的備份
      例如虛擬機快照、儲存設備快照

請選擇 [1/2]：
[WARN] 你選擇使用自己的備份

  稽核紀錄在 02:16:02 確認全部寫入，服務在 02:16:13 停止。
  請現在做快照。快照須在停機後開始，並確認資料目錄和 .env 都包含在
  同一次可還原的備份中。

  快照必須包含
EOF
  [[ $output != *憑證* ]] || { echo "zh-TW, no tls/: $output"; return 1; }
  own_interactive ja $'2\nsnap\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  diff <(own_head) - <<'EOF' || return 1
[ ?? ] アップグレード前のバックアップ

  [1] スクリプトで完全バックアップを取る（推奨）
      データベース、録画、監査ファイル、設定ファイル。
      推定 18.4 GB、約 12 分
  [2] 自分のバックアップを使う
      例：仮想マシンのスナップショット、ストレージのスナップショット

選択してください [1/2]：
[WARN] 自分のバックアップを使うことを選びました

  監査記録は 02:16:02 にすべて書き込み済みを確認し、
  サービスは 02:16:13 に停止しました。
  いまスナップショットを取ってください。停止後に開始し、データフォルダーと
  .env が同じ復元可能なバックアップに含まれることを確認してください。

  スナップショットに含めるもの
EOF
  [[ $output != *証明書* ]] || { echo "ja, no tls/: $output"; return 1; }
  local l word
  # With tls/ (a link counts too) every language names them in the choice and in the paragraph.
  ln -s /nonexistent "$ROOT/tls"
  for l in zh-TW en ja; do
    case $l in zh-TW) word=憑證 ;; en) word=ertificate ;; ja) word=証明書 ;; esac
    own_interactive "$l" $'2\nsnap\n2026-09-30 02:18\n/doc\nyes'
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    own_head | sed -n '/\[1\]/,/\[2\]/p' | grep -q "$word" || { echo "$l, choice: $output"; return 1; }
    own_head | sed -n '/^\[WARN\]/,$p' | sed '$d' | grep -q "$word" || { echo "$l, paragraph: $output"; return 1; }
  done
}

@test "own backup, interactive: a snapshot started before the stop is refused, word for word" {
  own_setup
  for l in zh-TW en; do
    own_interactive "$l" $'2\nvm-snap-1\n2026-09-30 02:10'
    [ "$status" -eq 1 ] || { echo "$output"; return 1; }
    diff <(printf '%s\n' "$output" | sed -n '/^\[FAIL\]/,$p' | sed "s#$ROOT#/opt/custodexa#g") \
      "$TESTS_DIR/snapshots/s09-early.$l.txt" || { echo "differs: $l"; return 1; }
  done
}

@test "own backup: earlier the same day, the same minute as the stop, or a day before: all refused" {
  own_setup
  # Full answers follow, so only the time check can refuse.
  for t in '2026-09-30 00:05' '2026-09-30 02:16' '2026-09-29 23:59'; do
    own_interactive en $'2\nsnap\n'"$t"$'\n/doc\nyes'
    [ "$status" -eq 1 ] || { echo "accepted $t"; return 1; }
    [[ $output == *"The snapshot time ${t#* } is before the stop time 02:16:13"* ]] || { echo "$output"; return 1; }
  done
  own_interactive en $'2\nsnap\n2026-09-30 02:17\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
}

@test "own backup: a malformed time is asked again; no yes, no name or no procedure is refused" {
  own_setup
  own_interactive en $'2\nsnap\n30/09 02:18\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [[ $output == *"Enter the time as YYYY-MM-DD HH:MM"* ]] || return 1
  own_interactive en $'2\nsnap\n2026-09-30 02:18\n/doc\ny'
  [ "$status" -eq 1 ] || return 1
  [[ $output == *"The snapshot was not confirmed"* && $output == *"up -d"* ]] || return 1
  own_interactive en $'2\n\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 1 ] || return 1
  own_interactive en $'2\nsnap\n2026-09-30 02:18\n\nyes'
  [ "$status" -eq 1 ]
}

@test "own backup: empty or EOF answers print refusal and commands to resume the old service" {
  own_setup
  local answers
  for answers in $'2\nsnap\n' $'2\nsnap' $'2\n' $'2\nsnap\n2026-09-30 02:18\n'; do
    own_interactive en "$answers"
    [ "$status" -eq 1 ] || { echo "$output"; return 1; }
    [[ $output == *"[FAIL] The snapshot was not confirmed"* ]] || { echo "$output"; return 1; }
    [[ $output == *"current/compose.yml up -d"* && $output == *"custodexa.sh status"* ]] \
      || { echo "$output"; return 1; }
  done
}

@test "own backup: EOF at the backup choice prints refusal and commands to resume" {
  own_setup
  run bash -c 'LANG=en; . "$1/lib/common.sh"; cx_load_libs "$1"; . "$1/lib/backup_ref.sh"
    CX_ROOT=$2 CX_UP_KIND=package; cx_br_choose "18.4 GB" 12 0' _ "$SRC" "$ROOT" </dev/null
  [ "$status" -eq 1 ] || { echo "$output"; return 1; }
  [[ $output == *"[FAIL] The snapshot was not confirmed"* ]] || { echo "$output"; return 1; }
  [[ $output == *"current/compose.yml up -d"* && $output == *"custodexa.sh status"* ]]
}

@test "recovery status commands carry only an explicitly requested language" {
  own_setup
  run bash -c 'CX_LANG_FLAG=zh-TW; . "$1/lib/common.sh"; cx_load_libs "$1"; . "$1/lib/backup_ref.sh"
    CX_ROOT=$2; cx_br_resume' _ "$SRC" "$ROOT"
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [[ $output == *"custodexa.sh status --lang zh-TW"* ]] || { echo "$output"; return 1; }
  run bash -c 'CX_LANG_FLAG=""; . "$1/lib/common.sh"; cx_load_libs "$1"; . "$1/lib/backup_ref.sh"
    CX_ROOT=$2 CX_UP_KIND=package; cx_br_resume' _ "$SRC" "$ROOT"
  [[ $output == *"custodexa.sh status"* && $output != *"custodexa.sh status --lang"* ]]
}

@test "stopped upgrade recovery starts the old services and checks status in the chosen language" {
  own_setup
  run bash -c 'CX_LANG_FLAG=ja; . "$1/lib/common.sh"; cx_load_libs "$1"
    . "$1/lib/upgrade_output.sh"; . "$1/lib/stop_check.sh"
    CX_ROOT=$2 CX_UP_KIND=package CX_BK_SERVICES="backend guacd frontend"; cx_up_resume_cmd' _ "$SRC" "$ROOT"
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [[ $output == *"start backend guacd frontend"* && $output == *"custodexa.sh status --lang ja"* ]]
}

own_flags() { # <expected status> <ref> <time> <restore>
  local want=$1
  shift
  run env CX_BACKUP_REF="$1" CX_BACKUP_TIME="$2" CX_BACKUP_RESTORE="$3" bash -c '
    . "$1/lib/common.sh"; CX_LANG_FLAG=en; cx_load_libs "$1"
    . "$1/lib/backup_ref.sh"; CX_ROOT=$2; cx_br_noninteractive' _ "$SRC" "$ROOT"
  [ "$status" -eq "$want" ] || { echo "$output"; return 1; }
}

@test "own backup, --backup-ref: the two companion options are required" {
  own_setup
  own_flags 2 snap '' '' || return 1
  own_flags 2 snap '2026-09-30 02:18' '' || return 1
  own_flags 2 snap '' /doc || return 1
  own_flags 2 '' '2026-09-30 02:18' /doc || return 1
  own_flags 2 snap '2026-09-30T02:18' /doc || return 1
  [[ $output == *"YYYY-MM-DD HH:MM"* ]]
}

@test "own backup, --backup-ref: refused while the services run (exit 3), nothing recorded" {
  own_setup
  docker_says container_inspect 'true 0001-01-01T00:00:00Z'
  cp "$ROOT/state.json" "$BATS_TEST_TMPDIR/state.before"
  own_flags 3 snap '2026-09-30 02:18' /doc || return 1
  [[ $output == *"Your own backup has to be taken after the services stop."* ]] || return 1
  cmp "$ROOT/state.json" "$BATS_TEST_TMPDIR/state.before"
}

@test "own backup, --backup-ref after the operator stopped the services: time, drain, acceptance" {
  own_setup
  own_flags 1 snap '2026-09-30 02:10' /doc || return 1
  [[ $output == *"The snapshot time 02:10 is before the stop time 02:16:13"* ]] || return 1
  own_flags 1 snap '2026-09-30 01:59' /doc || return 1
  backend_stderr logs '稽核佇列排空逾時：3 列未確認落地（已降級寫檔 3 列、worker 持有中未回報 0 列、確定遺失 0 列）'
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  [[ $output == *"did not drain"* ]] || return 1
  rm -f "$FAKE_DOCKER_REPLAY/logs.err"
  own_flags 0 vm-snap-custodexa-20260930-0218 '2026-09-30 02:18' /doc || return 1
  [ "$output" = "[WARN] Using your backup vm-snap-custodexa-20260930-0218 (02:18, after the stop at 02:16:13);
       the script makes none." ] || { echo "$output"; return 1; }
  docker_says container_inspect 'garbage'
  own_flags 1 snap '2026-09-30 02:18' /doc
}

@test "own backup: recorded in state.json for status, the answers kept as given in a private file" {
  own_setup
  cx_state_load "$ROOT/state.json"
  CX_BR_REF=vm-snap-1 CX_BR_TIME='2026-09-30 02:18' CX_BR_RESTORE='虛擬化平台操作手冊 第 4 章'
  CX_BR_EPOCH=$(date -d '2026-09-30 02:18' +%s)
  cx_br_record 20260930-021613
  cx_state_load "$ROOT/state.json"
  [ "$(cx_state_get last_backup.kind)" = external ] || return 1
  [ "$(cx_state_get last_backup.id)" = 20260930-021613 ] || return 1
  [ "$(cx_state_get last_backup.external_ref)" = vm-snap-1 ] || return 1
  [ "$(cx_state_get last_backup.external_restore)" = "see backups/20260930-021613/external.txt" ] || return 1
  [ "$(cx_state_get last_backup.external_time)" = 2026-09-30T02:18:00+0000 ] || return 1
  [ "$(cx_state_get last_backup.stopped_at)" = 2026-09-30T02:16:13+0000 ] || return 1
  [ "$(cx_state_get last_backup.taken_at)" = 2026-09-30T02:18:00+0000 ] || return 1
  grep -qx 'restore=虛擬化平台操作手冊 第 4 章' "$ROOT/backups/20260930-021613/external.txt" || return 1
  [ "$(stat -c %a "$ROOT/backups/20260930-021613")" = 700 ] || return 1
  [ "$(stat -c %a "$ROOT/backups/20260930-021613/external.txt")" = 600 ]
}

@test "own backup, external database: no choice offered, and the database is on the list" {
  own_setup
  run bash -c 'CX_LANG_FLAG=en; . "$1/lib/common.sh"; cx_load_libs "$1"; . "$1/lib/backup_ref.sh"
    cx_br_set_stop 2026-09-30T02:16:13Z
    cx_br_choose "18.4 GB" 12 1 && [ "$CX_BR_CHOICE" = 2 ] && cx_br_interactive 02:16:02 1' _ "$SRC" \
    <<<$'snap\n2026-09-30 02:18\n/doc\nyes'
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [[ $output != *"Choose [1/2]"* ]] || return 1
  [[ $output == *"    Database         a full backup of the external database taken
                     after 02:16:13"* ]]
}

# resume_of: cx_br_resume as the upgrade calls it.
resume_of() {
  run bash -c 'CX_LANG_FLAG="" LANG=en; . "$1/lib/common.sh"; cx_load_libs "$1"; . "$1/lib/backup_ref.sh"
    CX_ROOT=$2; cx_br_resume' _ "$SRC" "$ROOT"
}

# The command lines of the output, as typed without sudo.
typed_cmds() { printf '%s\n' "$output" | grep '^    ' | sed 's/^    //; s/^sudo //'; }

@test "own backup refused, package deployment: the cancel command starts current/compose.yml with the release's image references" {
  mkdir -p "$ROOT/current"
  printf '%s\n' CUSTODEXA_IMAGE_BACKEND=ghcr.io/custodexa/backend:1.13.0 \
    CUSTODEXA_IMAGE_FRONTEND=ghcr.io/custodexa/frontend:1.13.0 >"$ROOT/current/images.env"
  resume_of
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  [ "$(printf '%s\n' "$output" | sed "s#$ROOT#/opt/custodexa#g" | sed -n '/^  To cancel/,$p')" = "$(sed -n '/^  To cancel/,$p' "$TESTS_DIR/snapshots/s09-early.en.txt")" ] \
    || { echo "$output"; return 1; }
  : >"$FAKE_DOCKER_LOG"
  (eval "$(typed_cmds | head -n 3)") || { typed_cmds; return 1; }
  grep -qxF "$(printf 'ARGS\tcompose -p custodexa --project-directory %s -f %s/current/compose.yml up -d\tIMG_BACKEND=ghcr.io/custodexa/backend:1.13.0' "$ROOT" "$ROOT")" \
    "$FAKE_DOCKER_LOG" || { cat "$FAKE_DOCKER_LOG"; return 1; }
}

@test "own backup accepts only confirmed zero drain counts across the log" {
  own_setup
  local zero='稽核佇列排空逾時：0 列未確認落地（已降級寫檔 0 列、worker 持有中未回報 0 列、確定遺失 0 列）'
  backend_stderr logs "$zero"
  own_flags 0 snap '2026-09-30 02:18' /doc || return 1
  backend_stderr logs "${zero/回報 0/回報 1}"$'\n'"$zero"
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  backend_stderr logs "${zero/：0/：?}"
  own_flags 1 snap '2026-09-30 02:18' /doc
}

@test "old backend: own backup matches worker failures to the same shutdown only" {
  own_setup
  local begin='2026/12/25 19:08:50 收到關閉訊號，開始優雅關閉...'
  local zero='2026/12/25 19:08:55 警告: 稽核佇列排空逾時：0 列未確認落地（已降級寫檔 0 列、worker 持有中未回報 0 列、確定遺失 0 列）'
  local failed='2026/12/25 19:08:52 Worker 0: 排空期限已到，停止取列（本輪已排空 10 列；手上 3 列未寫庫，其中 3 列已降級寫檔）'
  backend_stderr logs_--since "$zero"
  backend_stderr logs "$(printf '%s\n' "$begin" "$failed" "$zero" "$begin" "$zero")"
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  backend_stderr logs "$(printf '%s\n' "$begin" "$failed" "$begin" "$zero")"
  own_flags 0 snap '2026-09-30 02:18' /doc
}

backend_stderr() { printf '%s\n' "$2" >"$FAKE_DOCKER_REPLAY/$1.err"; }

backup_exit() {
  docker_says 'container_inspect_--format_{{.State.ExitCode}}-{{.State.OOMKilled}}-{{.State.StartedAt}}-{{.State.Running}}' "$1 2026-09-30T01:00:00Z false"
}

@test "shutdown evidence: own backup checks only latest exit, writes and log readability" {
  own_setup
  local begin='收到關閉訊號，開始優雅關閉...' failed='警告: 稽核日誌 channel 滿載，降級至檔案備份'
  backend_stderr logs "$begin"$'\n'"$failed"$'\n''伺服器關閉過程有未完成項目，以非零碼結束'
  backend_stderr logs_--since "$begin"
  own_flags 0 snap '2026-09-30 02:18' /doc || return 1
  backup_exit '137 false'
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  [[ $output == *"Stopping the services failed"* ]] || return 1
  backup_exit '1 false'
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  backup_exit '0 false'
  backend_stderr logs_--since "$begin"$'\n'"$failed"
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  backend_stderr logs_--since "$begin"
  docker_rc logs_--since 1
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  [[ $output == *'backend log could not be read'* ]]
}

@test "request text: own backup ignores request fields but retains shutdown failures" {
  own_setup
  local begin='2026/12/25 19:08:50 收到關閉訊號，開始優雅關閉...'
  local audit='2026/12/25 19:08:51 [Audit] Worker 1 接收日誌：demo /example/'
  local gin='[GIN] 2026/12/25 - 19:08:51 | 200 | 1ms | 192.0.2.1 | GET "/example/"'
  local started='Custodexa 後端服務啟動成功' ended='伺服器關閉過程有未完成項目，以非零碼結束'
  local failed='2026/12/25 19:08:53 警告: 稽核日誌 channel 滿載，降級至檔案備份' prefix
  for prefix in "$audit" "$gin"; do
    backup_exit '0 false'
    backend_stderr logs "$begin"$'\n'"${prefix}稽核日誌 channel 滿載"
    own_flags 0 snap '2026-09-30 02:18' /doc || return 1
    backend_stderr logs "$begin"$'\n'"$prefix$started"$'\n'"$failed"
    own_flags 1 snap '2026-09-30 02:18' /doc || return 1
    backup_exit '1 false'
    backend_stderr logs "$begin"$'\n'"$prefix$ended"
    own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  done
  backup_exit '0 false'
  backend_stderr logs "$begin"$'\n'"$audit"$'\n'"2026/12/25 19:08:52 $started"$'\n'"$failed"
  own_flags 1 snap '2026-09-30 02:18' /doc
}

@test "own backup: history ignores stdout and rejects partial stderr reads" {
  own_setup
  docker_says logs '稽核佇列排空逾時：3 列未確認落地（已降級寫檔 3 列、worker 持有中未回報 0 列、確定遺失 0 列）'
  backend_stderr logs_--since '伺服器已優雅關閉'
  own_flags 0 snap '2026-09-30 02:18' /doc || return 1
  backend_stderr logs '伺服器已優雅關閉'
  docker_rc logs 1
  own_flags 1 snap '2026-09-30 02:18' /doc || return 1
  [[ $output == *'backend log could not be read'* ]]
}
