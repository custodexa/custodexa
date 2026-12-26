# shellcheck shell=bash
# Scan in log order. A container can span several starts, and the worker can
# report after the timeout. Never copy paths or database errors into the run log.
cx_drain_reports() {
  LC_ALL=C awk -v scope="$1" -v code="${2:-0}" '
    function finish() {
      if ((scope == "latest" || timeout) && reason != "") print "drain: " reason
      timeout = stopping = 0
      reason = ""
    }
    {
      # Standard Go logger, with no interval expressions for older awk versions.
      dated = sub(/^[0-9][0-9][0-9][0-9]\/[0-9][0-9]\/[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9] /, "")
    }

    # The latest stream already starts at the container start time. Once
    # shutdown begins, only the history scan needs to separate earlier runs.
    scope == "history" && $0 == "Custodexa 後端服務啟動成功" { finish(); next }
    scope == "history" && /^(伺服器關閉過程有未完成項目，以非零碼結束|伺服器已優雅關閉)$/ { finish(); next }
    /^收到關閉訊號，開始優雅關閉([.][.][.])?$/ {
      if (scope == "history") finish()
      stopping = 1
    }
    # A joined resource error can occupy its own line without a timestamp.
    /^(警告: |(收束步驟 "段 2 資源" 未乾淨完成: )?seal: 釋放 "auditService" 失敗: )?稽核佇列排空逾時/ {
      if (stopping) stepFailed = 1
      timeout = 1
      print substr($0, index($0, "稽核佇列排空逾時"))
      next
    }
    # A direct resource error can precede the entire release loop. Joined
    # errors for subsequent resources have no step prefix or timestamp.
    scope == "latest" && stopping {
      if (/^收束步驟 "段 2 資源" 未乾淨完成: / &&
          !/^收束步驟 "段 2 資源" 未乾淨完成: seal: 釋放 "[^"]+" 失敗: /)
        incomplete = 1
      if (/^(收束步驟 "段 2 資源" 未乾淨完成: )?seal: 釋放 "auditService" /)
        incomplete = 1
      if (dated && /^收束步驟 "(主監聽|解封端點獨立監聽|進行中的下載|段 2 資源)" 未乾淨完成: /)
        stepFailed = 1
      if (dated && stepFailed && $0 == "伺服器關閉過程有未完成項目，以非零碼結束")
        completed = 1
    }
    /^Worker [^:]*: 排空期限已到，停止取列/ {
      if ($0 !~ /^Worker [0-9]+: 排空期限已到，停止取列（本輪已排空 [0-9]+ 列；手上 0 列未寫庫，其中 0 列已降級寫檔）$/)
        reason = "worker rows unconfirmed"
    }
    # Regular traffic can also produce these lines. Only count shutdown writes.
    stopping && /^Worker [^:]*: 批次寫入失敗/ {
      if ($0 !~ /^Worker (-1|[0-9]+): 批次寫入失敗（[0-9]+ 條），逐列隔離後 [0-9]+ 條入庫、0 條仍失敗；錯誤: /)
        reason = "batch rows unconfirmed"
    }
    stopping && /^(警告: (稽核日誌 channel 滿載|收回金鑰材料前寫出稽核佇列失敗:)|錯誤: (稽核列逐列重試仍失敗（|稽核日誌寫入失敗:))/ {
      reason = "audit write unconfirmed"
    }
    stopping && /^錯誤: (開啟 fallback 檔案失敗|寫入 fallback 檔案失敗|序列化稽核日誌失敗):/ {
      reason = "audit fallback failed"
    }
    END {
      finish()
      if (incomplete || (code == 1 && !completed)) print "drain: shutdown incomplete"
    }
  '
}

# Check the last run for every stop. An operator-supplied snapshot also
# requires the original timeout check across the entire container history.
# CX_DRAIN_FAILURE and CX_DRAIN_MSG are read by the stop and snapshot callers.
# shellcheck disable=SC2034
cx_drain_confirmed() {
  local state code oom started running extra lines history line
  local zero='稽核佇列排空逾時：0 列未確認落地（已降級寫檔 0 列、worker 持有中未回報 0 列、確定遺失 0 列）'
  CX_DRAIN_FAILURE=""
  CX_DRAIN_MSG=st_log_unreadable
  state=$(docker container inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}} {{.State.StartedAt}} {{.State.Running}}' custodexa-backend 2>/dev/null) || return 1
  read -r code oom started running extra <<<"$state"
  if [[ $running != false || $oom != false || ! $code =~ ^[01]$ || -z $started || -n $extra ]]; then
    CX_DRAIN_FAILURE="drain: abnormal container exit or unreadable state"
    CX_DRAIN_MSG=st_stop_failed
    return 1
  fi

  # The Go logger uses stderr. Discard stdout so a partial SQL line cannot
  # obscure the start of the next message. Require a complete read each time.
  lines=$(set -o pipefail; docker logs --since "$started" custodexa-backend 2>&1 >/dev/null | cx_drain_reports latest "$code") || return 1
  if [ "$1" = snapshot ]; then
    history=$(set -o pipefail; docker logs custodexa-backend 2>&1 >/dev/null | cx_drain_reports history) || return 1
    lines+=$'\n'"$history"
  fi
  local empty=0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if [ "$line" != "$zero" ]; then
      CX_DRAIN_FAILURE=$line
      CX_DRAIN_MSG=st_drain_timeout
      if [ "$line" = "drain: shutdown incomplete" ]; then CX_DRAIN_MSG=st_stop_failed; fi
      return 1
    fi
    empty=1
  done <<<"$lines"
  if [ "$empty" = 1 ]; then
    cx_log CHECK "drain: $zero"
  fi
  return 0
}
