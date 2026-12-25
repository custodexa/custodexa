# 建立與重新佈署。先全部檢查，全部通過才開始寫入。

cx_valid_comment() {
	case $1 in '' | *[!A-Za-z0-9._-]*) return 1 ;; esac
	[ "${#1}" -le 64 ]
}

cx_valid_flag() {
	case $1 in 0 | 1) ;; *) return 1 ;; esac
}

# ---- 位址比對 ----

# IPv4 轉為整數，放進 cx_num
cx_ip4() {
	case $1 in '' | *[!0-9.]* | .* | *.) return 1 ;; esac
	cx_ifs=${IFS}
	IFS=.
	set -- $1
	IFS=${cx_ifs}
	[ "$#" -eq 4 ] || return 1
	for cx_part in "$@"; do
		case ${cx_part} in '' | 0?* | ????*) return 1 ;; esac
		[ "${cx_part}" -le 255 ] || return 1
	done
	cx_num=$((($1 << 24) + ($2 << 16) + ($3 << 8) + $4))
}

# 以冒號分隔的十六進位各組，逐組接到 cx_words，並累計 cx_groups
cx_ip6_groups() {
	[ -n "$1" ] || return 0
	cx_ifs=${IFS}
	IFS=:
	set -- $1
	IFS=${cx_ifs}
	for cx_part in "$@"; do
		case ${cx_part} in '' | ?????*) return 1 ;; esac
		cx_words="${cx_words} $((0x${cx_part}))"
		cx_groups=$((cx_groups + 1))
	done
}

# IPv6 展開為八個十進位數，放進 cx_words
cx_ip6() {
	case $1 in *[!0-9A-Fa-f:]* | *::*::* | *:::*) return 1 ;; *:*) ;; *) return 1 ;; esac
	cx_words=
	cx_groups=0
	case $1 in
	*::*)
		cx_ip6_groups "${1%%::*}" || return 1
		cx_front=${cx_words}
		cx_words=
		cx_ip6_groups "${1#*::}" || return 1
		[ "${cx_groups}" -le 7 ] || return 1
		while [ "${cx_groups}" -lt 8 ]; do
			cx_front="${cx_front} 0"
			cx_groups=$((cx_groups + 1))
		done
		cx_words="${cx_front}${cx_words}"
		;;
	*)
		cx_ip6_groups "$1" || return 1
		;;
	esac
	[ "${cx_groups}" -eq 8 ]
}

# 位址 $1 是否落在 $2（位址或網段）。$2 不合法時回 2。
cx_addr_in() {
	cx_base=${2%%/*}
	case ${cx_base} in *:*) cx_max=128 ;; *) cx_max=32 ;; esac
	case $2 in */*) cx_bits=${2#*/} ;; *) cx_bits=${cx_max} ;; esac
	case ${cx_bits} in '' | *[!0-9]* | 0* | ????*) return 2 ;; esac
	[ "${cx_bits}" -le "${cx_max}" ] || return 2
	if [ "${cx_max}" = 32 ]; then
		cx_ip4 "${cx_base}" || return 2
		cx_base=${cx_num}
		cx_ip4 "$1" || return 1
		[ $((cx_num >> (32 - cx_bits))) -eq $((cx_base >> (32 - cx_bits))) ]
		return
	fi
	cx_ip6 "${cx_base}" || return 2
	cx_base=${cx_words}
	cx_ip6 "$1" || return 1
	set -- ${cx_words}
	for cx_part in ${cx_base}; do
		[ "${cx_bits}" -gt 0 ] || return 0
		cx_shift=0
		[ "${cx_bits}" -ge 16 ] || cx_shift=$((16 - cx_bits))
		[ $(($1 >> cx_shift)) -eq $((cx_part >> cx_shift)) ] || return 1
		cx_bits=$((cx_bits - 16))
		shift
	done
	return 0
}

# 清單 $2（逗號分隔）逐項比對位址 $1；任一項相符回 0，都不符回 1，清單不合法回 2。
cx_addr_in_list() {
	cx_addr=$1
	cx_ifs=${IFS}
	IFS=,
	set -- $2
	IFS=${cx_ifs}
	[ "$#" -ge 1 ] && [ "$#" -le 16 ] || return 2
	cx_match=1
	for cx_item in "$@"; do
		cx_addr_in "${cx_addr}" "${cx_item}"
		case $? in
		0) cx_match=0 ;;
		1) ;;
		*) return 2 ;;
		esac
	done
	return "${cx_match}"
}

cx_valid_sources() {
	case $1 in *[!0-9a-f.:/,]* | ,* | *, | *,,*) return 1 ;; esac
	cx_addr_in_list 0.0.0.0 "$1"
	[ "$?" -ne 2 ]
}

# ---- 檢查 ----

cx_check_deploy_params() {
	cx_step=params
	# 每個變數都要有指定；選填的以空值表示沒有
	[ -n "${CX_OLD_KEY+x}" ] && [ -n "${CX_EXPECT_UID+x}" ] && [ -n "${CX_SOURCES+x}" ] || cx_fail EXECUTOR_HOST_PARAM_INVALID
	cx_valid_account "${CX_ACCOUNT:-}" && cx_valid_marker "${CX_MARKER:-}" &&
		cx_valid_key "${CX_KEY:-}" && cx_valid_comment "${CX_KEY_COMMENT:-}" &&
		cx_valid_flag "${CX_ADOPT:-}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	[ -z "${CX_OLD_KEY}" ] || cx_valid_key "${CX_OLD_KEY}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	[ -z "${CX_EXPECT_UID}" ] || cx_valid_uid "${CX_EXPECT_UID}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	[ -z "${CX_SOURCES}" ] || cx_valid_sources "${CX_SOURCES}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
}

cx_check_deploy_tools() {
	cx_step=tools
	cx_need sudo
	cx_check_rename
	cx_adder=
	if command -v useradd; then
		cx_need usermod chage
		cx_adder=useradd
	elif command -v adduser && cx_is_busybox adduser; then
		cx_need chpasswd
		cx_adder=busybox
	else
		cx_fail EXECUTOR_HOST_TOOL_MISSING "missing: useradd"
	fi
}

# 規則目錄存在、只有 root 能寫（否則 sudo 不採用），且主設定檔有引入它
cx_check_rule_dir() {
	cx_step=sudoers
	[ -d "${cx_rule_dir}" ] && [ ! -L "${cx_rule_dir}" ] && cx_owned_by "${cx_rule_dir}" 0 &&
		grep -Eq '^[[:space:]]*[@#]includedir[[:space:]]+"?/etc/sudoers\.d/?"?([[:space:]].*)?$' /etc/sudoers ||
		cx_fail EXECUTOR_HOST_SUDOERS_DIR_NOT_INCLUDED
}

# 沿行程的上層找出這條連線的資訊：來源位址，以及登入殼層啟動時的搜尋路徑。
# 經 sudo 執行時本身的環境已被清掉，要從上層行程讀。讀到 sshd 為止。
cx_read_connection() {
	cx_conn=${SSH_CONNECTION:-}
	cx_login_path=
	cx_seen_path=
	cx_pid=$$
	cx_depth=0
	while [ "${cx_depth}" -lt 32 ] && [ "${cx_pid:-0}" -gt 1 ] && [ -r "/proc/${cx_pid}/environ" ]; do
		case $(sed -n 's/^Name:[[:space:]]*//p' "/proc/${cx_pid}/status") in
		sshd*)
			# 一般帳號的連線由該帳號身分的 sshd 行程持有；root 的搜尋路徑與一般帳號不同，不採用
			grep -Eq '^Uid:[[:space:]]+0[[:space:]]' "/proc/${cx_pid}/status" || cx_login_path=${cx_seen_path}
			break
			;;
		esac
		cx_env=$(tr '\000' '\n' <"/proc/${cx_pid}/environ")
		cx_seen=$(printf '%s\n' "${cx_env}" | sed -n 's/^SSH_CONNECTION=//p' | sed -n 1p)
		if [ -n "${cx_seen}" ]; then
			[ -n "${cx_conn}" ] || cx_conn=${cx_seen}
			cx_seen_path=$(printf '%s\n' "${cx_env}" | sed -n 's/^PATH=//p' | sed -n 1p)
		fi
		cx_pid=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/${cx_pid}/status")
		cx_depth=$((cx_depth + 1))
	done
	cx_client=${cx_conn%% *}
}

# 專用帳號日後執行 sudo 時的搜尋路徑：主機有設定 secure_path 時用它；
# 沒有時用同一個 SSH 服務給一般帳號的搜尋路徑，取不到才用常見的預設值。
cx_find_search_path() {
	cx_run sudo -V || cx_fail EXECUTOR_HOST_TOOL_MISSING "sudo: ${cx_out}"
	cx_search=$(printf '%s\n' "${cx_out}" | sed -n "s/^Value to override user's .PATH with: //p" | sed -n 1p)
	[ -n "${cx_search}" ] || cx_search=${cx_login_path}
	[ -n "${cx_search}" ] || cx_search=/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin
}

# 依搜尋路徑找出程式 $1，放進 cx_found。不解開連結：BusyBox 依呼叫名稱決定行為。
cx_find_tool() {
	cx_found=
	cx_tool=$1
	cx_ifs=${IFS}
	IFS=:
	set -- ${cx_search}
	IFS=${cx_ifs}
	for cx_part in "$@"; do
		case ${cx_part} in /*) ;; *) continue ;; esac
		cx_part=${cx_part%/}
		if [ -f "${cx_part}/${cx_tool}" ] && [ -x "${cx_part}/${cx_tool}" ]; then
			cx_found=${cx_part}/${cx_tool}
			break
		fi
	done
	[ -n "${cx_found}" ] || cx_fail EXECUTOR_HOST_TOOL_MISSING "not in search path: ${cx_tool}"
	cx_valid_tool_path "${cx_found}" "${cx_tool}" && cx_root_only_path "${cx_found}" ||
		cx_fail EXECUTOR_HOST_TOOL_PATH_UNSAFE "unsafe path: ${cx_found}"
}

# 路徑上的每一層（含每一個連結與它指向的每一層）都屬於 root，且不能被群組或其他人寫入。
cx_root_only_path() {
	cx_todo=$1
	cx_at=
	cx_links=0
	cx_owned_by / 0 || return 1
	while [ -n "${cx_todo}" ]; do
		case ${cx_todo} in /*) cx_todo=${cx_todo#/}; continue ;; esac
		cx_name=${cx_todo%%/*}
		case ${cx_todo} in */*) cx_todo=${cx_todo#*/} ;; *) cx_todo= ;; esac
		case ${cx_name} in
		.) continue ;;
		..) cx_at=${cx_at%/*}; continue ;;
		esac
		cx_next=${cx_at}/${cx_name}
		if [ -L "${cx_next}" ]; then
			cx_links=$((cx_links + 1))
			[ "${cx_links}" -le 16 ] && cx_lstat "${cx_next}" && [ "${cx_owner}" = 0 ] || return 1
			cx_link=$(readlink "${cx_next}") || return 1
			case ${cx_link} in /*) cx_at= ;; esac
			cx_todo=${cx_link}/${cx_todo}
			continue
		fi
		cx_owned_by "${cx_next}" 0 || return 1
		cx_at=${cx_next}
	done
}

cx_check_rule_paths() {
	cx_step=tool_path
	cx_find_search_path
	cx_find_tool chpasswd
	cx_chpasswd=${cx_found}
	cx_find_tool tar
	cx_tar=${cx_found}
}

# 帳號的三種情形：不存在（create）、註解欄等於這次的標記（resume）、其他人的（要指定接管，
# 或是先前接管過的同一個帳號）。帶了先前接管時的 uid 就先核對，不同即停下
cx_check_account() {
	cx_step=account
	cx_lookup_account
	cx_origin=created
	if [ -z "${cx_entry}" ]; then
		cx_mode_of_work=create
		cx_check_name_service
		cx_check_new_home
		cx_check_new_group
		return
	fi
	[ -z "${CX_EXPECT_UID}" ] || [ "${cx_uid}" = "${CX_EXPECT_UID}" ] || cx_fail EXECUTOR_HOST_ADOPTED_UID_MISMATCH
	if [ "${cx_gecos}" = "${cx_want_gecos}" ]; then
		cx_mode_of_work=resume
	elif [ "${CX_ADOPT}" = 1 ] || [ -n "${CX_EXPECT_UID}" ]; then
		cx_mode_of_work=adopt
		cx_origin=adopted
	else
		cx_fail EXECUTOR_HOST_ACCOUNT_EXISTS
	fi
	cx_valid_uid "${cx_uid}" && cx_valid_uid "${cx_gid}" && cx_valid_home "${cx_home}" ||
		cx_fail EXECUTOR_HOST_HOST_VALUE_INVALID
	cx_step=files
	if [ "${cx_mode_of_work}" = resume ]; then
		cx_resumable_files_ok
	else
		cx_account_files_ok
	fi || cx_fail EXECUTOR_HOST_ACCOUNT_FILES_UNSAFE
}

# 查無帳號而名稱服務含本機檔以外的來源時附旗標：目錄服務連不上時查詢結果與「沒有」相同。
# 部分發行版預設就列了 sss 而沒有啟用，所以 sss 要主機上有它的服務端點才算。
cx_check_name_service() {
	[ -r /etc/nsswitch.conf ] || return 0
	cx_sources=$(sed -n -e 's/#.*//' -e 's/\[[^]]*\]//g' -e 's/^[[:space:]]*passwd:[[:space:]]*//p' /etc/nsswitch.conf | tr '\n\t' '  ')
	for cx_part in ${cx_sources}; do
		case ${cx_part} in
		files | altfiles | compat | db | systemd) ;;
		sss) [ ! -S /var/lib/sss/pipes/nss ] || { cx_emit "flag external_name_service"; return 0; } ;;
		*) cx_emit "flag external_name_service"; return 0 ;;
		esac
	done
}

# 預定的家目錄還沒有東西，上層目錄存在且可寫（唯讀掛載時 root 也寫不進去）
cx_check_new_home() {
	cx_step=home
	cx_default_home || cx_fail EXECUTOR_HOST_UNEXPECTED "useradd: ${cx_out}"
	cx_plain_home "${cx_home}" || cx_fail EXECUTOR_HOST_HOST_VALUE_INVALID
	if [ -e "${cx_home}" ] || [ -L "${cx_home}" ]; then
		cx_fail EXECUTOR_HOST_HOME_PATH_OCCUPIED
	fi
	[ -d "${cx_root}/" ] && [ -w "${cx_root}/" ] && ! cx_read_only_mount "${cx_root}/" ||
		cx_fail EXECUTOR_HOST_HOME_PARENT_NOT_WRITABLE "missing or not writable: ${cx_root}/"
}

# 目錄 $1 所在的掛載點是唯讀。部分殼層的 -w 對 root 一律成立，所以另看掛載資訊；讀不到時不判定。
cx_read_only_mount() {
	[ -r /proc/self/mountinfo ] || return 1
	cx_at=$(cd -P "$1" && pwd -P) || return 1
	awk -v at="${cx_at%/}/" '
		{ point = $5; sub(/\/$/, "", point) }
		index(at, point "/") == 1 && length(point) >= longest {
			longest = length(point)
			for (i = 7; i < NF && $i != "-"; i++);
			ro = ("," $6 "," $(i + 3) ",") ~ /,ro,/
		}
		END { exit ro ? 0 : 1 }' /proc/self/mountinfo
}

# 建帳號時要建立同名的專屬群組；名稱服務的群組也算
cx_check_new_group() {
	cx_step=group
	if command -v getent; then
		cx_run getent group "${CX_ACCOUNT}"
		case $? in
		0) cx_fail EXECUTOR_HOST_GROUP_EXISTS ;;
		2) ;;
		*) cx_fail EXECUTOR_HOST_UNEXPECTED "getent: ${cx_out}" ;;
		esac
	fi
	! grep -q "^${CX_ACCOUNT}:" /etc/group || cx_fail EXECUTOR_HOST_GROUP_EXISTS
}

cx_check_rule_file() {
	cx_step=rule_file
	cx_classify_rule "${cx_rule_file}"
	cx_rule_kind=${cx_kind}
	[ "${cx_rule_kind}" != other ] || cx_fail EXECUTOR_HOST_RULE_FILE_CONFLICT
}

cx_check_source() {
	cx_step=source
	[ -n "${CX_SOURCES}" ] || return 0
	# 讀不到來源與來源不在清單分開：前者改清單沒有用
	[ -n "${cx_client}" ] || cx_fail EXECUTOR_HOST_SOURCE_UNKNOWN
	cx_addr_in_list "${cx_client}" "${CX_SOURCES}" || cx_fail EXECUTOR_HOST_SOURCE_NOT_IN_LIST
}

# ---- 寫入 ----

cx_create_account() {
	cx_step=create
	cx_want_home=${cx_home}
	if [ "${cx_adder}" = useradd ]; then
		cx_run useradd -m -U -d "${cx_home}" -s /bin/sh -c "${cx_want_gecos}" "${CX_ACCOUNT}"
	else
		cx_run adduser -D -h "${cx_home}" -s /bin/sh -g "${cx_want_gecos}" "${CX_ACCOUNT}"
	fi || cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "${cx_out}"
	cx_entry=$(grep "^${CX_ACCOUNT}:" /etc/passwd | sed -n 1p)
	cx_split_entry
	[ "${cx_gecos}" = "${cx_want_gecos}" ] && [ "${cx_home}" = "${cx_want_home}" ] ||
		cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "new account does not match"
}

# 家目錄屬於該帳號、權限 0700。上一次沒有建成的在這裡補建，建到一半的改回該帳號。
cx_settle_home() {
	cx_step=create
	if [ ! -e "${cx_home}" ] && [ ! -L "${cx_home}" ]; then
		cx_run mkdir "${cx_home}" || cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "${cx_out}"
		! command -v restorecon || cx_run restorecon "${cx_home}" || cx_emit "diag $(cx_printable "restorecon: ${cx_out}")"
	fi
	[ ! -L "${cx_home}" ] && [ -d "${cx_home}" ] && cd -P "${cx_home}" ||
		cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "home directory not usable"
	! cx_half_made . || chown "${cx_uid}:${cx_gid}" "${cx_dot}" ||
		cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "home directory owner not set"
	cx_lstat . && [ "${cx_owner}" = "${cx_uid}" ] && chmod u=rwx,go=,g-s "${cx_dot}" && cx_lstat . && [ "${cx_mode}" = 700 ] ||
		cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "home directory does not match"
}

# 密碼欄設為不可用但非鎖定的值（鎖定的值會讓部分 SSH 服務拒絕公鑰登入），並取消到期
cx_open_account() {
	cx_step=create
	if [ "${cx_adder}" = useradd ]; then
		cx_run usermod -p '*' "${CX_ACCOUNT}" && cx_run chage -m 0 -M -1 -I -1 -E -1 "${CX_ACCOUNT}"
	else
		# 不用 here-document：部分殼層會為它在 /tmp 建暫存檔
		cx_run sh -c 'printf "%s\n" "$1" | chpasswd -e' sh "${CX_ACCOUNT}:*"
	fi || cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "${cx_out}"
	cx_line=$(grep "^${CX_ACCOUNT}:" /etc/shadow | sed -n 1p)
	# 建帳號被強制結束時可能只寫了帳號列；BusyBox 的工具不會補上這一列，要先移除再重新建立
	[ -n "${cx_line}" ] || cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "no entry in /etc/shadow"
	cx_ifs=${IFS}
	IFS=:
	set -- ${cx_line}
	IFS=${cx_ifs}
	[ "${2:-}" = '*' ] && [ "${3:-}" != 0 ] || cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "password field not set"
	case ${5:-} in '' | -1 | 99999) ;; *) cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "password expiry not cleared" ;; esac
	case ${7:-}${8:-} in '' | -1 | -1-1) ;; *) cx_fail EXECUTOR_HOST_CREATE_ACCOUNT_FAILED "account expiry not cleared" ;; esac
}

cx_write_rule() {
	cx_step=rule
	cx_text=$(cx_rule_text "${cx_chpasswd}" "${cx_tar}" && printf x)
	cx_rule_stage=staged
	rm -f "${cx_rule_new}" "${cx_rule_prev}"
	(
		set -C
		printf '%s' "${cx_text%x}" >"${cx_rule_new}"
	) || cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "rule file not written"
	[ "$(cat "${cx_rule_new}" && printf x)" = "${cx_text}" ] ||
		cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "rule file incomplete"
	cx_run visudo -cf "${cx_rule_new}" || cx_fail EXECUTOR_HOST_RULE_SYNTAX_FAILED "${cx_out}"
	chown 0:0 "${cx_rule_new}" && chmod 0440 "${cx_rule_new}" ||
		cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "rule file mode not set"
	cx_run sync "${cx_rule_new}" || cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "rule file not flushed: ${cx_out}"
	if [ "${cx_rule_kind}" != none ]; then
		# 以硬連結留住原檔本身：還原後內容、權限與時間都與動手前相同，也不需要額外空間
		ln "${cx_rule_file}" "${cx_rule_prev}" || cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "previous rule file not kept"
		cx_rule_had=1
	fi
	cx_rule_stage=swapped
	mv -f "${cx_rule_new}" "${cx_rule_file}" || cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "rule file not in place"
	cx_sudoers_ok || cx_fail EXECUTOR_HOST_RULE_SYNTAX_FAILED "${cx_out}"
	cx_rule_stage=
	rm -f "${cx_rule_prev}"
}

cx_write_key() {
	cx_step=key
	cx_line="${CX_KEY} ${CX_KEY_COMMENT}"
	[ -z "${CX_SOURCES}" ] || cx_line="from=\"${CX_SOURCES}\" ${cx_line}"
	cx_enter_ssh_dir create || cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "key directory not usable"
	cx_keep=x
	if [ "${cx_origin}" = adopted ] && [ -e authorized_keys ]; then
		cx_keep_others "${CX_KEY}" "${CX_OLD_KEY}" ||
			cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "existing keys not readable"
	fi
	cx_replace_keys "${cx_keep%x}${cx_line}${cx_nl}" || cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "key file not written"
	if [ "${cx_origin}" = created ]; then
		# 平台建立的帳號只認平台的一把鑰匙：SSH 服務預設也讀第二個檔名
		chmod u=rwx,go= "${cx_dot}" && rm -f "${cx_dot}/authorized_keys2" ||
			cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "key directory not restricted"
	fi
	cx_relabel_ssh_dir
}

# 寫入次序：帳號、公鑰、規則。給出特權的規則最後寫，前面任何一步失敗或被終止時主機上都沒有它。
cx_work() {
	cx_check_deploy_params
	cx_check_root
	cx_check_common_tools
	cx_check_deploy_tools
	cx_take_lock
	cx_check_rule_dir
	cx_check_sudoers_syntax
	cx_read_connection
	cx_check_rule_paths
	[ "${cx_adder}" != busybox ] || cx_check_tool_leftovers
	cx_check_account
	cx_check_rule_file
	cx_check_source
	cx_begin_write
	[ "${cx_mode_of_work}" != create ] || cx_create_account
	[ "${cx_origin}" != created ] || cx_settle_home
	[ "${cx_origin}" != created ] || cx_open_account
	cx_write_key
	cx_write_rule
	cx_emit "value origin ${cx_origin}"
	cx_emit "value uid ${cx_uid}"
	cx_emit "value home ${cx_home}"
	cx_emit "end ok"
}
