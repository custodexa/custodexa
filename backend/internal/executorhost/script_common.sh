# 建立、重新佈署與移除共用的函式。本檔只有定義，載入時不執行任何動作。
#
# 變數與函式一律以 cx_ 開頭；由伺服端填入的參數以 CX_ 開頭。
# fd 3 是結果列的出口，fd 8 是主機端的鎖；兩者都不讓系統工具繼承，
# 以免工具帶起的背景程式讓連線收不了尾，或讓鎖留在別的行程手上。

# 執行環境與固定值。必須是第一個函式：腳本開頭被讀走時，它不存在或前綴不成立，cx_main 據此結束。
cx_init() {
	PATH=/usr/sbin:/usr/bin:/sbin:/bin
	LC_ALL=C
	export PATH LC_ALL
	umask 077
	set -f
	unset CDPATH GREP_OPTIONS POSIXLY_CORRECT TAR_OPTIONS
	cx_valid_prefix "${CX_PREFIX:-}" || return 1
	cx_ready=1
	cx_nl='
'
	cx_phase=check
	cx_step=params
	cx_late=0
	cx_out=
	cx_out_file=
	cx_rule_stage=
	cx_rule_had=0
	cx_key_tmp=
	# 會寫入的動作不直接寫相對路徑：腳本開頭被讀走而只剩半個函式時，這三個變數是空的，動作不成立
	cx_key_new=./.custodexa-authorized-keys.new
	cx_dot=.
	cx_ssh=.ssh
	# 登入環境可能留下沒有換行的半列文字，先換行再送第一列
	printf '\n' >&3
	cx_emit "start"
	cx_valid_fixed || cx_fail EXECUTOR_HOST_PARAM_INVALID
	cx_rule_dir=/etc/sudoers.d
	cx_rule_file=${cx_rule_dir}/${CX_RULE_NAME}
	# 檔名含句點的檔案不會被引入
	cx_rule_new=${cx_rule_file}.new
	cx_rule_prev=${cx_rule_file}.prev
	cx_want_gecos="${CX_GECOS_PREFIX} ${CX_MARKER:-}"
	cx_deadline=$(($(date +%s) + CX_LIMIT_SECONDS))
	# 對端斷線不中斷寫到一半的步驟；要求結束時先復原
	trap '' HUP PIPE
	trap 'cx_fail EXECUTOR_HOST_INTERRUPTED' TERM INT
}

# 一列結果：前綴（含該次執行專屬的隨機值）加上以空白分隔的欄位。
cx_emit() {
	printf '%s %s\n' "${CX_PREFIX}" "$*" >&3
}

# 只留可見的 ASCII 並截短；換行也變成空白，所以工具的訊息不可能自成一列結果。
cx_printable() {
	printf '%s' "$1" | tr -c '\040-\176' ' ' | cut -c "1-${CX_DIAG_MAX}"
}

# 剩餘秒數放進 cx_remaining；已到期時回非 0。
cx_left() {
	cx_remaining=$((cx_deadline - $(date +%s)))
	[ "${cx_remaining}" -gt 0 ]
}

# 在剩餘時限內執行系統工具，到期先要求結束，再過 5 秒強制結束。輸出（含標準錯誤）收在 cx_out。
#
# 寫入段的輸出收到只有 root 進得去的檔案：帳號工具的掛勾可能留下背景程式並一直持有輸出，
# 用命令替換會等到它結束。檢查段不建立任何檔案，用命令替換；那裡執行的工具沒有掛勾。
cx_run() {
	cx_out=
	cx_left || { cx_late=1; return 124; }
	if [ "${cx_phase}" = check ]; then
		cx_out=$(timeout -k 5 "${cx_remaining}" "$@" 2>&1 3>&- 8<&-)
		cx_rc=$?
	else
		rm -f "${cx_out_file}"
		(
			set -C
			: >"${cx_out_file}"
		) || { cx_out="output file not created"; return 1; }
		timeout -k 5 "${cx_remaining}" "$@" >>"${cx_out_file}" 2>&1 3>&- 8<&-
		cx_rc=$?
		cx_out=$(sed -n 1,50p "${cx_out_file}")
		rm -f "${cx_out_file}"
	fi
	case ${cx_rc} in
	124 | 137 | 143) cx_left || cx_late=1 ;;
	esac
	return "${cx_rc}"
}

# 以原因碼結束。第二個參數是診斷文字（可省略）。寫入段中的失敗先復原再回報。
cx_fail() {
	trap '' TERM INT
	cx_reason=$1
	# 檢查段還沒有自己的輸出檔；停在忙碌時，那個檔屬於另一支正在執行的
	[ "${cx_phase}" != write ] || rm -f "${cx_out_file}"
	[ "${cx_late}" = 0 ] || cx_reason=EXECUTOR_HOST_TIMEOUT
	cx_rollback
	[ -z "${2:-}" ] || cx_emit "diag $(cx_printable "$2")"
	cx_emit "end fail ${cx_phase} ${cx_step} ${cx_reason}"
	exit 1
}

# 復原尚未完成的檔案動作：規則檔回到動手前的那一份，暫存檔移除。
# 帳號與家目錄不在復原範圍，由下一次執行以標記接續。
cx_rollback() {
	case ${cx_rule_stage} in
	staged)
		rm -f "${cx_rule_new}" "${cx_rule_prev}"
		;;
	swapped)
		if [ "${cx_rule_had}" = 1 ]; then
			mv -f "${cx_rule_prev}" "${cx_rule_file}" || cx_emit "flag rule_restore_failed"
		else
			rm -f "${cx_rule_file}" || cx_emit "flag rule_restore_failed"
		fi
		rm -f "${cx_rule_new}" "${cx_rule_prev}"
		;;
	esac
	cx_rule_stage=
	[ -z "${cx_key_tmp}" ] || rm -f "${cx_key_tmp}"
	cx_key_tmp=
}

# ---- 固定值與參數的形狀 ----

cx_valid_prefix() {
	case $1 in CXR-*) ;; *) return 1 ;; esac
	case ${1#CXR-} in *[!0-9a-f]*) return 1 ;; esac
	[ "${#1}" -eq 36 ]
}

# 規則檔名不得含句點：含句點的檔案不會被引入
cx_valid_fixed() {
	case ${CX_RULE_NAME:-} in '' | [!a-z0-9]* | *[!a-z0-9_-]*) return 1 ;; esac
	case ${CX_GECOS_PREFIX:-} in '' | [!A-Za-z0-9]* | *[!A-Za-z0-9\ _-]*) return 1 ;; esac
	cx_valid_limit "${CX_LIMIT_SECONDS:-}" && cx_valid_limit "${CX_DIAG_MAX:-}" && cx_valid_limit "${CX_KEY_MAX:-}"
}

cx_valid_limit() {
	case $1 in '' | 0* | *[!0-9]* | ??????*) return 1 ;; esac
}

cx_valid_account() {
	case $1 in '' | [!a-z_]* | *[!a-z0-9_-]*) return 1 ;; esac
	[ "${#1}" -le 32 ]
}

cx_valid_marker() {
	case $1 in *[!0-9a-f]*) return 1 ;; esac
	[ "${#1}" -eq 32 ]
}

# 「型別 本體」兩欄
cx_valid_key() {
	case ${1%% *} in
	ssh-ed25519 | ssh-rsa | ecdsa-sha2-nistp256 | ecdsa-sha2-nistp384 | ecdsa-sha2-nistp521) ;;
	*) return 1 ;;
	esac
	case $1 in *' '*) ;; *) return 1 ;; esac
	case ${1#* } in '' | *[!A-Za-z0-9+/=]*) return 1 ;; esac
	[ "${#1}" -le "${CX_KEY_MAX}" ]
}

cx_valid_uid() {
	case $1 in '' | *[!0-9]* | 0?*) return 1 ;; esac
	[ "${#1}" -le 10 ] && [ "$1" -le 4294967294 ]
}

cx_valid_home() {
	case $1 in /*) ;; *) return 1 ;; esac
	case $1 in *[!A-Za-z0-9/._-]*) return 1 ;; esac
	[ "${#1}" -le 255 ]
}

# 規則裡的程式路徑：絕對路徑、限定字元、結尾為指定的程式名。
cx_valid_tool_path() {
	case $1 in *[!A-Za-z0-9/._-]*) return 1 ;; /*/"$2") ;; *) return 1 ;; esac
}

# ---- 檢查 ----

cx_check_root() {
	cx_step=root
	[ "$(id -u)" = 0 ] || cx_fail EXECUTOR_HOST_NOT_ROOT
}

cx_need() {
	for cx_tool in "$@"; do
		command -v "${cx_tool}" || cx_fail EXECUTOR_HOST_TOOL_MISSING "missing: ${cx_tool}"
	done
}

cx_is_busybox() {
	case $("$1" --help 2>&1 3>&- 8<&-) in *BusyBox*) ;; *) return 1 ;; esac
}

cx_check_common_tools() {
	cx_step=tools
	cx_need stat grep sed awk cut tr cat date readlink mv rm ln mkdir chown chmod sync timeout flock visudo
	timeout -k 1 5 true || cx_fail EXECUTOR_HOST_TOOL_MISSING "unsupported: timeout"
	cx_find_work_dir
}

# 取代公鑰檔的改名要能把目標一律當成檔名（-T）。較舊的 BusyBox 沒有這個選項，在寫入之前就停下。
# 兩個名稱都是空字串，不論支不支援都不會動到檔案；不支援時訊息會提到選項。
cx_check_rename() {
	case $(mv -fT "" "" 2>&1 3>&- 8<&-) in
	*option*) cx_fail EXECUTOR_HOST_TOOL_MISSING "unsupported: mv -T" ;;
	esac
}

# 工具輸出的存放目錄：屬於 root、其他人寫不進去
cx_find_work_dir() {
	for cx_part in /run /root; do
		[ ! -L "${cx_part}" ] && [ -d "${cx_part}" ] && [ -w "${cx_part}" ] && cx_owned_by "${cx_part}" 0 || continue
		cx_out_file=${cx_part}/${CX_RULE_NAME}.out
		return
	done
	cx_fail EXECUTOR_HOST_UNEXPECTED "no usable directory for tool output"
}

# 以 /etc/sudoers 的檔案鎖表示本腳本正在執行：不建立任何檔案，行程結束時由核心釋放，
# 而且只有 root 開得了這個檔，其他使用者占不住它。
cx_take_lock() {
	cx_step=lock
	[ -f /etc/sudoers ] && [ -r /etc/sudoers ] || cx_fail EXECUTOR_HOST_SUDOERS_INVALID "missing: /etc/sudoers"
	exec 8</etc/sudoers
	flock -n 8 || cx_fail EXECUTOR_HOST_BUSY
}

# 指定主設定檔時只看語法（含引入的檔案），不看擁有者與權限：sudo 本身會採用權限為 0644 的規則檔。
cx_sudoers_ok() {
	cx_run visudo -cf /etc/sudoers
}

cx_check_sudoers_syntax() {
	cx_step=sudoers
	cx_report_rule_modes
	cx_sudoers_ok || cx_fail EXECUTOR_HOST_SUDOERS_INVALID "${cx_out}"
}

# 規則目錄中會被引入、權限不是 0440 的檔案
cx_report_rule_modes() {
	cx_names=
	set +f
	for cx_part in "${cx_rule_dir}"/*; do
		case ${cx_part##*/} in *.* | *~) continue ;; esac
		[ ! -L "${cx_part}" ] && [ -f "${cx_part}" ] && cx_lstat "${cx_part}" || continue
		[ "${cx_mode}" = 440 ] || cx_names="${cx_names} ${cx_part##*/}"
	done
	set -f
	[ -n "${cx_names}" ] || return 0
	cx_emit "flag sudoers_file_mode"
	cx_emit "diag $(cx_printable "mode is not 0440:${cx_names}")"
}

# BusyBox 的帳號工具先寫這些檔再改名；被強制結束時留下的檔會讓之後每一次改帳號檔都失敗。
# 可能屬於正在執行的工具，只回報、不刪除。
cx_check_tool_leftovers() {
	cx_step=leftover
	for cx_part in passwd shadow group gshadow; do
		[ ! -e "/etc/${cx_part}+" ] && [ ! -L "/etc/${cx_part}+" ] ||
			cx_fail EXECUTOR_HOST_ACCOUNT_TOOL_LEFTOVER "present: /etc/${cx_part}+"
	done
}

# 查帳號。cx_entry 為空表示沒有這個帳號；查詢失敗與「沒有」分開處理。
cx_lookup_account() {
	cx_entry=
	if command -v getent; then
		cx_run getent passwd "${CX_ACCOUNT}"
		case $? in
		0)
			cx_entry=$(printf '%s\n' "${cx_out}" | grep "^${CX_ACCOUNT}:" | sed -n 1p)
			[ -n "${cx_entry}" ] || cx_fail EXECUTOR_HOST_UNEXPECTED "getent: unexpected entry"
			;;
		2) ;;
		*) cx_fail EXECUTOR_HOST_UNEXPECTED "getent: ${cx_out}" ;;
		esac
	fi
	[ -n "${cx_entry}" ] || cx_entry=$(grep "^${CX_ACCOUNT}:" /etc/passwd | sed -n 1p)
	cx_split_entry
}

# 新帳號預設的家目錄，放進 cx_home，上層目錄放進 cx_root。查詢失敗時回非 0。
cx_default_home() {
	cx_root=/home
	if command -v useradd; then
		cx_run useradd -D || return 1
		cx_root=$(printf '%s\n' "${cx_out}" | sed -n 's/^HOME=//p' | sed -n 1p)
		cx_root=${cx_root%/}
	fi
	cx_home=${cx_root}/${CX_ACCOUNT}
}

cx_split_entry() {
	cx_ifs=${IFS}
	IFS=:
	set -- ${cx_entry}
	IFS=${cx_ifs}
	cx_uid=${3:-}
	cx_gid=${4:-}
	cx_gecos=${5:-}
	cx_home=${6:-}
}

# 擁有者與權限（不跟隨連結），放進 cx_owner、cx_mode
cx_lstat() {
	cx_meta=$(stat -c '%u %a' "$1") || return 1
	cx_owner=${cx_meta%% *}
	cx_mode=${cx_meta#* }
}

# 群組或其他人可寫入時回非 0
cx_mode_private() {
	case ${cx_mode} in *[2367]? | *[2367]) return 1 ;; esac
}

# $1 屬於 uid $2，且不能被群組或其他人寫入
cx_owned_by() {
	cx_lstat "$1" && [ "${cx_owner}" = "$2" ] && cx_mode_private
}

# 寫法標準（沒有多餘的斜線與 . 、..）而且最後一段是帳號名的家目錄路徑
cx_plain_home() {
	cx_valid_home "$1" || return 1
	case $1/ in *//* | */./* | */../*) return 1 ;; esac
	[ "${1##*/}" = "${CX_ACCOUNT}" ]
}

# 目錄 $1 除了本腳本的公鑰暫存檔以外是空的
cx_only_our_temp() {
	set +f
	set -- "$1"/* "$1"/.[!.]* "$1"/..?*
	set -f
	for cx_part in "$@"; do
		[ -e "${cx_part}" ] || [ -L "${cx_part}" ] || continue
		[ "./${cx_part##*/}" = "${cx_key_new}" ] || return 1
	done
}

# 建到一半的目錄：不是連結、屬於 root、其他人寫不進去，而且是空的
cx_half_made() {
	[ "${cx_uid}" != 0 ] && [ ! -L "$1" ] && [ -d "$1" ] && cx_owned_by "$1" 0 && cx_only_our_temp "$1"
}

# 平台建立的帳號：除了一般的條件，另外接受由寫入段補齊的狀態——家目錄不存在、家目錄或 .ssh 建到一半。
cx_resumable_files_ok() {
	if [ ! -e "${cx_home}" ] && [ ! -L "${cx_home}" ]; then
		cx_plain_home "${cx_home}"
		return
	fi
	cx_half_made "${cx_home}" && return 0
	[ ! -L "${cx_home}" ] && [ -d "${cx_home}" ] && cx_owned_by "${cx_home}" "${cx_uid}" || return 1
	cx_half_made "${cx_home}/.ssh" || cx_account_files_ok
}

# 帳號的家目錄、.ssh 與 authorized_keys 各為預期型別、屬於該帳號、不能被其他人寫入。
# .ssh 與 authorized_keys 可以不存在。
cx_account_files_ok() {
	[ ! -L "${cx_home}" ] && [ -d "${cx_home}" ] && cx_owned_by "${cx_home}" "${cx_uid}" || return 1
	cx_path=${cx_home}/.ssh
	[ -e "${cx_path}" ] || [ -L "${cx_path}" ] || return 0
	[ ! -L "${cx_path}" ] && [ -d "${cx_path}" ] && cx_owned_by "${cx_path}" "${cx_uid}" || return 1
	cx_path=${cx_path}/authorized_keys
	[ -e "${cx_path}" ] || [ -L "${cx_path}" ] || return 0
	[ ! -L "${cx_path}" ] && [ -f "${cx_path}" ] && cx_owned_by "${cx_path}" "${cx_uid}"
}

# ---- 規則檔 ----

cx_rule_text() {
	printf '%s ALL=(root) NOPASSWD: %s\n%s ALL=(root) NOPASSWD: %s -cf - -C /etc sudoers sudoers.d\n' \
		"${CX_ACCOUNT}" "$1" "${CX_ACCOUNT}" "$2"
}

# 檔案 $1 的歸屬，放進 cx_kind：none（沒有）、own（平台的格式且帳號名相同）、
# empty（屬於 root 的空檔：改名之後、內容落到磁碟之前斷電會留下，不帶任何規則）、other（其餘）
cx_classify_rule() {
	cx_kind=none
	[ -e "$1" ] || [ -L "$1" ] || return 0
	cx_kind=other
	[ ! -L "$1" ] && [ -f "$1" ] || return 0
	if [ ! -s "$1" ]; then
		cx_lstat "$1" && [ "${cx_owner}" = 0 ] && cx_kind=empty
		return 0
	fi
	cx_lead="${CX_ACCOUNT} ALL=(root) NOPASSWD: "
	cx_first=$(sed -n 1p "$1")
	cx_second=$(sed -n 2p "$1")
	cx_first=${cx_first#"${cx_lead}"}
	cx_second=${cx_second#"${cx_lead}"}
	cx_second=${cx_second%" -cf - -C /etc sudoers sudoers.d"}
	cx_valid_tool_path "${cx_first}" chpasswd && cx_valid_tool_path "${cx_second}" tar || return 0
	[ "$(cat "$1" && printf x)" = "$(cx_rule_text "${cx_first}" "${cx_second}" && printf x)" ] || return 0
	cx_kind=own
}

# ---- 公鑰檔 ----

# 目前所在目錄屬於該帳號且不能被其他人寫入
cx_here_ok() {
	cx_owned_by . "${cx_uid}"
}

# 進入帳號的 .ssh。之後的動作都以目前目錄為準，不再沿路徑解析。
# $1 為 create 時不存在就建立，平台建立的帳號另把建到一半的改回該帳號；否則不存在回 2。
# 家目錄屬於該帳號，它隨時能把 .ssh 換成別的東西，所以先進入再改目前目錄的擁有者。
cx_enter_ssh_dir() {
	cd -P "${cx_home}" && cx_here_ok && cx_parent=$(stat -c '%d:%i' .) || return 1
	cx_fresh=0
	if [ ! -e .ssh ] && [ ! -L .ssh ]; then
		[ "$1" = create ] || return 2
		mkdir "${cx_ssh}" || return 1
		cx_fresh=1
	fi
	[ ! -L .ssh ] && [ -d .ssh ] || return 1
	cd -P ./.ssh || return 1
	if [ "${cx_fresh}" = 1 ] || { [ "$1:${cx_origin:-}" = create:created ] && cx_half_made .; }; then
		cx_ours_to_hand_over && chown "${cx_uid}:${cx_gid}" "${cx_dot}" || return 1
	fi
	cx_here_ok
}

# 目前目錄可以交給該帳號：就在它的家目錄底下、屬於 root，除了本腳本的暫存檔以外是空的。
# 進入之前可能被換成連到別處的連結，或帳號自己家目錄裡另一個屬於 root 的目錄。
cx_ours_to_hand_over() {
	[ "$(stat -c '%d:%i' ..)" = "${cx_parent}" ] && cx_owned_by . 0 && cx_only_our_temp .
}

# 讀 authorized_keys，內容放進 cx_keys，之後的比對與改寫都用這一份。目前目錄必須是 .ssh。
# 先開檔，再對已開啟的描述子核對型別與擁有者，然後從同一個描述子讀：先查路徑再依路徑開檔的話，
# 帳號能在兩步之間換成連結，讓 root 讀別的檔案。另核對它就是目前目錄裡的那個檔（不跟隨連結）：
# 屬於該帳號的檔案也可能放在它進不去的目錄裡，只看擁有者會替它把內容抄出來。
# 開啟具名管道會一直等，檔案也可能大到讀不完，所以整段受時限管制；讀取以 exec 取代殼層本身，
# 因為部分 timeout 只結束它直接啟動的那個行程。
cx_read_keys() {
	cx_left || { cx_late=1; return 1; }
	cx_keys=$(timeout -k 5 "${cx_remaining}" sh -c '
		exec <"$1" || exit 1
		id=$(stat -L -c "%d:%i:%u:%f" /proc/self/fd/0)
		case ${id} in *:"$2":8???) ;; *) exit 1 ;; esac
		case $(stat -c "%d:%i:%u:%f" "$1") in "${id:-none}") exec cat ;; *) exit 1 ;; esac
	' sh ./authorized_keys "${cx_uid}" 3>&- 8<&- && printf x) || { cx_left || cx_late=1; return 1; }
	cx_keys=${cx_keys%x}
}

# 從標準輸入讀公鑰檔的內容，印出公鑰本體不等於 $1、$2 的行，其餘原樣保留。
# 只比型別與本體，不比註解；行首的選項照 sshd 的方式略過（引號內的空白不算分隔）。
# 部分 awk 處理一行的時間隨行長平方成長，而行長由該帳號決定，所以同樣受時限管制（cx_remaining）。
cx_other_keys() {
	timeout -k 5 "${cx_remaining}" awk -v k1="$1" -v k2="$2" '
	function pair(s, n, f) {
		n = split(s, f, /[ \t]+/)
		return (n < 2) ? "" : (f[1] " " f[2])
	}
	function after_options(s, i, c, quoted) {
		quoted = 0
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (c == "\\" && substr(s, i + 1, 1) == "\"") { i++; continue }
			if (c == "\"") quoted = !quoted
			else if (!quoted && (c == " " || c == "\t")) break
		}
		s = substr(s, i)
		sub(/^[ \t]+/, "", s)
		return s
	}
	function ours(s, p) {
		sub(/\r$/, "", s)
		sub(/^[ \t]+/, "", s)
		if (s == "" || substr(s, 1, 1) == "#") return 0
		p = pair(s)
		if (p != "" && (p == k1 || p == k2)) return 1
		p = pair(after_options(s))
		return p != "" && (p == k1 || p == k2)
	}
	{ if (!ours($0)) print }' 3>&- 8<&-
}

# 讀公鑰檔，把公鑰本體不等於 $1、$2 的行放進 cx_keep；尾端多一個 x，換行才不會被去掉。
cx_keep_others() {
	cx_read_keys || return 1
	cx_left || { cx_late=1; return 1; }
	cx_keep=$(printf '%s' "${cx_keys}" | cx_other_keys "$1" "$2" && printf x) || { cx_left || cx_late=1; return 1; }
}

# 正式路徑上的公鑰檔就是剛寫的那個檔（裝置、inode 與型別），而且家目錄與 .ssh 都還是進入時的那兩個目錄。
# 每一層都不跟隨連結：.ssh 被移走、原處換成連過去的連結時，只看公鑰檔會以為還在原位。
cx_key_in_place() {
	[ "$(stat -c '%d:%i:%f' "${cx_home}/.ssh/authorized_keys")" = "${cx_written}" ] &&
		[ "$(stat -c '%d:%i' "${cx_home}" "${cx_home}/.ssh")" = "${cx_parent}${cx_nl}$(stat -c '%d:%i' .)" ]
}

# 以同目錄的暫存檔改名取代 authorized_keys，內容為 $1。目前目錄必須是 .ssh。
# 暫存檔以「不存在才建立」的方式開啟，不會跟著連結寫到別處；建立時權限即為 0600。
# 開啟之後，核對型別、寫入、讀回與改擁有者都對已開啟的描述子做：目錄屬於該帳號，路徑隨時可能被換成
# 硬連結、具名管道或裝置檔。殼層的「不存在才建立」不拒絕後兩者，所以寫入前先核對型別，整段受時限管制。
# 改名前先讓內容落到磁碟：檔案裡可能有帳號原有的公鑰，斷電後變成空檔時，重新佈署補不回來。
# 改名時把目標一律當成檔名：目標若在檢查之後被換成連到目錄的連結，一般的改名會把檔案移進那個目錄。
# 改名後核對正式路徑上就是剛寫的那個檔，途中有任何一層被換掉都不回報成功。
cx_replace_keys() {
	cx_key_tmp=${cx_key_new}
	rm -f "${cx_key_tmp}"
	cx_left || { cx_late=1; return 1; }
	cx_written=$(printf '%s' "$1" | timeout -k 5 "${cx_remaining}" sh -c '
		text=$(cat && printf x) || exit 1
		set -C
		exec 4>"$1" || exit 1
		out=/proc/$$/fd/4
		case $(stat -L -c "%u:%f" "${out}") in 0:8???) ;; *) exit 1 ;; esac
		printf "%s" "${text%x}" >&4 || exit 1
		[ "$(cat "${out}" && printf x)" = "${text}" ] || exit 1
		chown "$2" "${out}" && stat -L -c "%d:%i:%f" "${out}"
	' sh "${cx_key_tmp}" "${cx_uid}:${cx_gid}" 3>&- 8<&-) || { cx_left || cx_late=1; return 1; }
	cx_run sync "${cx_key_tmp}" || cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "key file not flushed: ${cx_out}"
	[ ! -d ./authorized_keys ] && mv -fT "${cx_key_tmp}" ./authorized_keys || return 1
	cx_key_in_place || return 1
	cx_key_tmp=
}

cx_relabel_ssh_dir() {
	command -v restorecon || return 0
	cx_run restorecon -R "${cx_home}/.ssh" || cx_emit "diag $(cx_printable "restorecon: ${cx_out}")"
}

# 進入寫入段。結果列寫不出去表示對端已經離開，此時還沒有任何寫入，直接結束。
cx_begin_write() {
	cx_left || { cx_late=1; cx_fail EXECUTOR_HOST_TIMEOUT; }
	cx_emit "phase write" || exit 1
	cx_phase=write
}
