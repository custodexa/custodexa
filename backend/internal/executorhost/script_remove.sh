# 在主機上移除。平台建立的帳號：刪規則檔、帳號與家目錄；接管的帳號：只移除平台寫入的部分。
# 是哪一種以主機帳號的註解欄為準，見 cx_settle_origin。
# 任一核對不符即停下，什麼都不動。

cx_check_remove_params() {
	cx_step=params
	cx_valid_account "${CX_ACCOUNT:-}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	# 有指定的變數都要合形狀，空值不算「沒有紀錄」
	[ -z "${CX_MARKER+x}" ] || cx_valid_marker "${CX_MARKER}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	[ -z "${CX_UID+x}" ] || cx_valid_uid "${CX_UID}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	[ -z "${CX_HOME+x}" ] || cx_valid_home "${CX_HOME}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	[ -z "${CX_OLD_KEY+x}" ] || cx_valid_key "${CX_OLD_KEY}" || cx_fail EXECUTOR_HOST_PARAM_INVALID
	# 尚未確認的佈署沒有 uid 與家目錄的紀錄，此時只憑標記；不能只有其中一個
	[ -n "${CX_MARKER+x}" ] && case ${CX_ORIGIN:-} in
	created) [ "${CX_UID+x}" = "${CX_HOME+x}" ] ;;
	adopted) [ -n "${CX_OLD_KEY+x}" ] ;;
	*) false ;;
	esac || cx_fail EXECUTOR_HOST_PARAM_INVALID
}

# 註解欄等於標記的帳號是平台建立的，紀錄為接管也一樣，與佈署時的認定相同：指定接管時主機上沒有這個帳號，
# 或接管的帳號後來被刪掉，都會由平台建立。這時的 uid 與家目錄以主機現況為準，紀錄裡的值屬於先前那個帳號。
cx_settle_origin() {
	cx_origin=${CX_ORIGIN}
	[ -n "${cx_entry}" ] || return 0
	[ "${cx_gecos}" != "${cx_want_gecos}" ] || cx_origin=created
}

cx_check_remove_tools() {
	cx_step=tools
	cx_remover=
	[ "${cx_origin}" = created ] || { cx_check_rename; return 0; }
	if command -v userdel; then
		cx_remover=userdel
	elif command -v deluser && cx_is_busybox deluser; then
		cx_remover=busybox
	else
		cx_fail EXECUTOR_HOST_TOOL_MISSING "missing: userdel"
	fi
}

# 規則檔不是平台為這個帳號寫的：不動它，其餘照常，並附旗標讓操作者知道它還在。
# 動手時要把規則檔移到備份的檔名，所以那裡有別人的檔案時先停下。
cx_check_remove_rule() {
	cx_step=rule_file
	cx_classify_rule "${cx_rule_file}"
	cx_rule_kind=${cx_kind}
	case ${cx_rule_kind} in
	other) cx_emit "flag rule_file_kept" ;;
	own | empty)
		cx_classify_rule "${cx_rule_prev}"
		[ "${cx_kind}" != other ] || cx_fail EXECUTOR_HOST_RULE_FILE_CONFLICT "present: ${cx_rule_prev}"
		;;
	esac
}

cx_check_created_account() {
	cx_step=account
	[ "${cx_gecos}" = "${cx_want_gecos}" ] || cx_fail EXECUTOR_HOST_REMOVE_MARKER_MISMATCH
	cx_valid_uid "${cx_uid}" && cx_valid_uid "${cx_gid}" || cx_fail EXECUTOR_HOST_HOST_VALUE_INVALID
	[ "${cx_uid}" = "${CX_UID:-${cx_uid}}" ] || cx_fail EXECUTOR_HOST_REMOVE_UID_MISMATCH
	cx_step=home
	cx_home_removable || cx_fail EXECUTOR_HOST_REMOVE_HOME_UNSAFE
	[ "${cx_home}" = "${CX_HOME:-${cx_home}}" ] || cx_fail EXECUTOR_HOST_REMOVE_HOME_MISMATCH
	cx_step=shared
	! cx_used_by_others || cx_fail EXECUTOR_HOST_REMOVE_SHARED
	[ "${cx_remover}" != busybox ] || cx_check_busybox_entries
	cx_step=mounts
	! cx_has_mounts || cx_fail EXECUTOR_HOST_REMOVE_MOUNT_POINT
	cx_check_no_processes
}

# BusyBox 的刪帳號工具會刪掉還有其他成員的同名群組，也會一次刪掉所有同名的帳號列
cx_check_busybox_entries() {
	cx_step=entries
	[ "$(grep -c "^${CX_ACCOUNT}:" /etc/passwd)" -le 1 ] ||
		cx_fail EXECUTOR_HOST_REMOVE_ENTRIES_SHARED "more than one account entry"
	! cx_group_in_use || cx_fail EXECUTOR_HOST_REMOVE_ENTRIES_SHARED "group has other members"
}

# 同名群組有其他成員，或是其他帳號的主要群組。沒有這個群組時回非 0。
cx_group_in_use() {
	cx_line=$(grep "^${CX_ACCOUNT}:" /etc/group | sed -n 1p)
	[ -n "${cx_line}" ] || return 1
	case ",${cx_line##*:}," in ,, | ",${CX_ACCOUNT},") ;; *) return 0 ;; esac
	cx_line=${cx_line%:*}
	awk -F: -v name="${CX_ACCOUNT}" -v gid="${cx_line##*:}" '
		$1 != name && $4 == gid { found = 1 }
		END { exit found ? 0 : 1 }' /etc/passwd
}

cx_is_system_dir() {
	case $1 in
	/ | /root | /home | /bin | /boot | /dev | /etc | /lib | /lib32 | /lib64 | /libx32) ;;
	/lost+found | /media | /mnt | /opt | /proc | /run | /sbin | /srv | /sys | /tmp | /usr | /var) ;;
	/bin/* | /boot/* | /dev/* | /etc/* | /lib/* | /lib64/* | /proc/* | /run/* | /sbin/* | /sys/* | /usr/*) ;;
	*) return 1 ;;
	esac
}

# cx_home 可以整個刪除：寫法標準、不是系統目錄、末段等於帳號名（平台建立時一律如此）、不是連結、
# 實際位置也不是系統目錄、擁有者是 cx_uid。實際位置放進 cx_real。
# 不存在也可以（建到一半的帳號），此時實際位置由上層目錄推得。
cx_home_removable() {
	cx_plain_home "${cx_home}" && ! cx_is_system_dir "${cx_home}" && [ ! -L "${cx_home}" ] || return 1
	if [ -e "${cx_home}" ]; then
		[ -d "${cx_home}" ] && cx_lstat "${cx_home}" && [ "${cx_owner}" = "${cx_uid}" ] || return 1
		cx_real=$(cd -P "${cx_home}" && pwd -P)
	else
		cx_real=$(cd -P "${cx_home%/*}/" && pwd -P)
		cx_real=${cx_real%/}/${CX_ACCOUNT}
	fi
	[ -n "${cx_real}" ] && ! cx_is_system_dir "${cx_real}"
}

# 有其他帳號使用 cx_uid，或家目錄就是 cx_home 或在它底下。本機檔與名稱服務都查。
# 兩邊都同時比登記的路徑與解開連結後的實際路徑：上層目錄是連結時，同一個位置有兩種寫法。
cx_used_by_others() {
	cx_all=
	if command -v getent; then
		cx_run getent passwd || cx_fail EXECUTOR_HOST_UNEXPECTED "getent: ${cx_out}"
		cx_all=${cx_out}
	fi
	cx_homes=$(printf '%s\n' "${cx_all}" | cat - /etc/passwd | awk -F: -v name="${CX_ACCOUNT}" -v uid="${cx_uid}" '
		$1 == name || NF < 6 { next }
		$3 == uid { print "uid"; exit }
		$6 ~ /^\// && !seen[$6]++ { print $6 }')
	case ${cx_nl}${cx_homes}${cx_nl} in *"${cx_nl}uid${cx_nl}"*) return 0 ;; esac
	cx_ifs=${IFS}
	IFS=${cx_nl}
	set -- ${cx_homes}
	IFS=${cx_ifs}
	cx_run sh -c 'for h in "$@"; do [ -d "$h" ] && cd -P "$h" && pwd -P; done; exit 0' sh "$@" ||
		cx_fail EXECUTOR_HOST_UNEXPECTED "home directories not resolved"
	printf '%s\n%s\n' "${cx_homes}" "${cx_out}" | awk -v a="${cx_home}" -v b="${cx_real}" '
		{ gsub(/\/+/, "/"); h = $0 "/"; sub(/\/\/$/, "/", h) }
		index(h, a "/") == 1 || index(h, b "/") == 1 { found = 1 }
		END { exit found ? 0 : 1 }'
}

cx_has_mounts() {
	[ -r /proc/self/mountinfo ] || cx_fail EXECUTOR_HOST_UNEXPECTED "missing: mountinfo"
	awk -v home="${cx_real}" 'index($5 "/", home "/") == 1 { found = 1 } END { exit found ? 0 : 1 }' /proc/self/mountinfo
}

# 刪帳號程式不一定會拒絕仍有行程的帳號，所以動手前自己查
cx_check_no_processes() {
	cx_step=processes
	set +f
	cat /proc/[0-9]*/status | awk -v uid="${cx_uid}" '
		$1 == "Uid:" { seen = 1; if ($2 == uid || $3 == uid || $4 == uid || $5 == uid) found = 1 }
		END { exit found ? 1 : (seen ? 0 : 2) }'
	cx_rc=$?
	set -f
	case ${cx_rc} in
	0) ;;
	1) cx_fail EXECUTOR_HOST_REMOVE_PROCESSES_RUNNING ;;
	*) cx_fail EXECUTOR_HOST_UNEXPECTED "process list not readable" ;;
	esac
}

# 帳號列已不在：前一次移除可能停在半途。找出留下的家目錄；確認屬於這次佈署的才列入刪除，
# 其餘記進 cx_left，最後以失敗回報。
cx_check_residue() {
	cx_step=residue
	cx_uid=${CX_UID:-}
	if [ -n "${CX_HOME+x}" ]; then
		cx_home=${CX_HOME}
	else
		# 沒有紀錄時看預設的位置；即使存在也無法確認是誰的
		cx_default_home || cx_fail EXECUTOR_HOST_UNEXPECTED "useradd: ${cx_out}"
	fi
	[ -e "${cx_home}" ] || [ -L "${cx_home}" ] || return 0
	if [ -n "${cx_uid}" ] && cx_home_removable && ! cx_used_by_others && ! cx_has_mounts; then
		cx_stale_home=${cx_home}
	else
		cx_left="${cx_left} ${cx_home}"
	fi
}

# ---- 寫入 ----

# 先移到不會被引入的檔名，整體檢查通過才真正刪除；不通過就放回去。
# 前一次執行被強制結束時留下的備份與暫存檔也在這裡清掉。
cx_remove_rule() {
	cx_step=rule
	for cx_part in "${cx_rule_new}" "${cx_rule_prev}"; do
		cx_classify_rule "${cx_part}"
		case ${cx_kind} in
		own | empty) rm -f "${cx_part}" || cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "not removed: ${cx_part}" ;;
		esac
	done
	case ${cx_rule_kind} in own | empty) ;; *) return 0 ;; esac
	cx_rule_had=1
	cx_rule_stage=swapped
	mv -f "${cx_rule_file}" "${cx_rule_prev}" || {
		cx_rule_stage=
		cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "rule file not removed"
	}
	cx_sudoers_ok || cx_fail EXECUTOR_HOST_RULE_SYNTAX_FAILED "${cx_out}"
	cx_rule_stage=
	rm -f "${cx_rule_prev}" || cx_fail EXECUTOR_HOST_RULE_WRITE_FAILED "rule file not removed"
}

cx_delete_account() {
	cx_step=delete
	cd /
	cx_had_home=0
	[ ! -e "${cx_home}" ] || cx_had_home=1
	if [ "${cx_remover}" = userdel ]; then
		cx_run userdel -r "${CX_ACCOUNT}"
	else
		cx_run deluser --remove-home "${CX_ACCOUNT}"
	fi
	cx_rc=$?
	# userdel 以 8 表示帳號仍在使用，以 12 表示家目錄沒有刪掉；家目錄本來就不存在時後者不算失敗
	[ "${cx_remover}:${cx_rc}" != userdel:8 ] || cx_fail EXECUTOR_HOST_REMOVE_PROCESSES_RUNNING "${cx_out}"
	[ "${cx_had_home}:${cx_rc}" != 0:12 ] || cx_rc=0
	[ "${cx_rc}" = 0 ] || cx_fail EXECUTOR_HOST_REMOVE_ACCOUNT_FAILED "${cx_out}"
	if grep -q "^${CX_ACCOUNT}:" /etc/passwd || [ -e "${cx_home}" ]; then
		cx_fail EXECUTOR_HOST_REMOVE_ACCOUNT_FAILED "account or home still present"
	fi
	# 專屬群組：刪帳號程式依主機設定可能留下它。有其他成員時是別人在用的，留著
	cx_group_in_use || cx_delete_group || cx_fail EXECUTOR_HOST_REMOVE_ACCOUNT_FAILED "group not removed: ${cx_out}"
	cx_report_shadow_entry
}

# 刪除同名群組；沒有這個群組時不做任何事
cx_delete_group() {
	grep -q "^${CX_ACCOUNT}:" /etc/group || return 0
	if command -v groupdel; then
		cx_run groupdel "${CX_ACCOUNT}"
	else
		cx_run delgroup "${CX_ACCOUNT}"
	fi
	! grep -q "^${CX_ACCOUNT}:" /etc/group
}

# 系統沒有只刪密碼檔一列的工具，不手改，只告知
cx_report_shadow_entry() {
	for cx_part in /etc/shadow /etc/gshadow; do
		[ -r "${cx_part}" ] && grep -q "^${CX_ACCOUNT}:" "${cx_part}" || continue
		cx_emit "flag shadow_entry_left"
		cx_emit "diag $(cx_printable "entry left in ${cx_part}")"
		return 0
	done
}

# 清掉可以確認的殘留；還有東西留著就不能回報成功
cx_clear_residue() {
	cx_step=residue
	cd /
	if [ -n "${cx_stale_home}" ]; then
		cx_run rm -rf "${cx_stale_home}"
		[ ! -e "${cx_stale_home}" ] || cx_left="${cx_left} ${cx_stale_home}"
	fi
	! cx_group_in_use && cx_delete_group || cx_left="${cx_left} group:${CX_ACCOUNT}"
	cx_report_shadow_entry
	[ -z "${cx_left}" ] || cx_fail EXECUTOR_HOST_REMOVE_RESIDUE "left:${cx_left}"
}

cx_remove_key() {
	cx_step=key
	cx_enter_ssh_dir existing
	case $? in
	0) ;;
	2) return 0 ;;
	*) cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "key directory not usable" ;;
	esac
	[ -e authorized_keys ] || return 0
	cx_keep_others "${CX_OLD_KEY}" "" || cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "existing keys not readable"
	[ "${cx_keep}" != "${cx_keys}x" ] || return 0
	cx_replace_keys "${cx_keep%x}" || cx_fail EXECUTOR_HOST_KEY_WRITE_FAILED "key file not written"
	cx_relabel_ssh_dir
}

cx_work() {
	cx_check_remove_params
	cx_check_root
	cx_check_common_tools
	cx_take_lock
	cx_check_sudoers_syntax
	cx_step=account
	cx_lookup_account
	cx_settle_origin
	cx_check_remove_tools
	[ "${cx_remover}" != busybox ] || cx_check_tool_leftovers
	cx_left=
	cx_stale_home=
	if [ "${cx_origin}" = created ]; then
		if [ -n "${cx_entry}" ]; then cx_check_created_account; else cx_check_residue; fi
	elif [ -n "${cx_entry}" ]; then
		cx_step=files
		[ ! -e "${cx_home}" ] || cx_account_files_ok || cx_fail EXECUTOR_HOST_ACCOUNT_FILES_UNSAFE
	fi
	cx_check_remove_rule
	# 動手前先回報：刪到一半失敗時，下一次就有紀錄可比。帳號列已不在時沒有可回報的現況
	if [ -n "${cx_entry}" ]; then
		cx_emit "value origin ${cx_origin}"
		if [ "${cx_origin}" = created ]; then
			cx_emit "value uid ${cx_uid}"
			cx_emit "value home ${cx_home}"
		fi
	fi
	cx_begin_write
	cx_remove_rule
	if [ "${cx_origin}" = created ]; then
		if [ -n "${cx_entry}" ]; then cx_delete_account; else cx_clear_residue; fi
	elif [ -n "${cx_entry}" ] && [ -e "${cx_home}" ]; then
		cx_remove_key
	fi
	cx_emit "end ok"
}
