#!/usr/bin/env bats
# 共用磁碟的內容不進備份。
# data/rdp-shared 存放進行中連線的檔案明文，連線結束時清空；備份若帶走它，檔案會留在備份裡，
# 還原時也會把已結束連線的檔案放回來。另外確認 compose 檔給兩個服務的是同一個目錄：
# 目錄不同時，使用者上傳的檔案後端讀不到。

load helper
load install_host
load backup_host
load upgrade_host

MARK='rdp shared plain text'

put_shared() {
  mkdir -p "$ROOT/data/rdp-shared/guacdrive-rdp-1755000000000000000/sub"
  printf '%s\n' "$MARK" >"$ROOT/data/rdp-shared/guacdrive-rdp-1755000000000000000/sub/report.txt"
}

# no_shared：備份檔與其中的每個壓縮檔，都沒有這個目錄的名稱，也沒有它的內容。
no_shared() {
  local x=$BATS_TEST_TMPDIR/x a
  rm -rf "$x"
  mkdir -p "$x/inner"
  /usr/bin/tar -xf "$BK_FILE" -C "$x" || return 1
  for a in "$x"/*.tar.gz; do /usr/bin/tar -xzf "$a" -C "$x/inner" || return 1; done
  [ -f "$x/inner/audit/fallback.log" ] || { echo "audit was not backed up"; return 1; }
  if find "$x" | grep -e rdp-shared -e guacdrive; then echo "the shared drive was backed up"; return 1; fi
  if grep -rlF "$MARK" "$x"; then echo "shared drive text in the backup"; return 1; fi
}

@test "rdp shared drive: in no member of a backup, with or without the recordings" {
  local opt
  for opt in "" --with-recordings; do
    rm -rf "${BATS_TEST_TMPDIR:?}"/*
    backup_host ui
    backup_strict
    fake sleep ':'
    clock
    put_shared
    # shellcheck disable=SC2086
    backup_run en --yes $opt
    [ "$status" -eq 0 ] || { echo "$output"; return 1; }
    bk_one || return 1
    [ "$(bk_mf contents.recordings)" = "$([ -n "$opt" ] && echo true || echo false)" ] || return 1
    no_shared || return 1
  done
}

@test "rdp shared drive: in no member of the backup an upgrade makes" {
  upgraded_host ui
  clock 0 3 0 41 0 4 0 11
  put_shared
  full_run en
  [ "$status" -eq 0 ] || { echo "$output"; return 1; }
  bk_one || return 1
  [ "$(bk_mf trigger)" = upgrade ] || return 1
  no_shared
}

# shared_lines <compose 檔>：列出檔案中與共用磁碟有關的行，去掉空白與註解。
shared_lines() {
  grep -v '^ *#' "$1" | sed -n -e '/rdp-shared/p' -e '/RDP_SHARED/p' -e '/^  rdp-shared-memory:/,/^ *o:/p' | sed 's/^ *//' | sort | uniq -c
}

@test "rdp shared drive: the three compose files give guacd and the backend the same folder" {
  local top=$SRC/../.. f
  # shellcheck disable=SC2016
  local mount='- ${RDP_SHARED_PATH:-${DATA_PATH:-./data}/rdp-shared}:/var/lib/custodexa/rdp-shared'
  for f in docker-compose.yml docker-compose.dev.yml packaging/compose.yml; do
    [ "$(grep -cF -- "$mount" "$top/$f")" -eq 2 ] || { echo "$f: the folder is not mounted in both services"; return 1; }
    diff <(shared_lines "$top/docker-compose.yml") <(shared_lines "$top/$f") || { echo "$f differs"; return 1; }
  done
}
