#!/bin/sh
# 在用完即丟的容器內以 root 執行：安裝 sudo 等必要套件，標記為可改動的主機，再跑主機端腳本的測試。
# 結束碼：0 通過、1 測試失敗、3 環境未就緒（套件裝不起來）。
set -u
. /etc/os-release
echo "os=${ID} ${VERSION_ID:-}"

install_packages() {
	if command -v apt-get >/dev/null 2>&1; then
		export DEBIAN_FRONTEND=noninteractive
		if [ "${VERSION_CODENAME:-}" = bullseye ]; then
			if [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
				install -D -m 0644 /ehp-bin/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt || return 1
			fi
			sed -i 's|^deb http:|deb https:|' /etc/apt/sources.list || return 1
		fi
		apt-get update -qq
		apt-get install -y -qq sudo && return 0
		# 已結束支援的版本，套件庫移到封存站
		[ "${VERSION_CODENAME:-}" = bullseye ] || return 1
		echo 'deb https://archive.debian.org/debian bullseye main' >/etc/apt/sources.list
		apt-get -o APT::Update::Error-Mode=any update -qq || return 1
		apt-get install -y -qq sudo
	elif command -v dnf >/dev/null 2>&1; then
		dnf install -y -q sudo shadow-utils tar util-linux
	elif command -v yum >/dev/null 2>&1; then
		[ "${ID}" != centos ] || sed -i -e 's|^mirrorlist=|#mirrorlist=|' \
			-e 's|^#baseurl=https\?://mirror\.centos\.org/|baseurl=https://vault.centos.org/|' /etc/yum.repos.d/CentOS-*.repo || return 1
		yum install -y -q sudo shadow-utils tar util-linux
	elif command -v zypper >/dev/null 2>&1; then
		zypper -q -n install sudo shadow tar util-linux gawk
	elif command -v apk >/dev/null 2>&1; then
		apk add -q sudo
	else
		return 1
	fi
}

if ! command -v sudo >/dev/null 2>&1 || ! command -v useradd >/dev/null 2>&1; then
	install_packages >/tmp/install.log 2>&1 || { tail -5 /tmp/install.log; echo "install=failed"; exit 3; }
	# 套件快取可達數百 MB，狀態比對每次都要整份讀過；留著會慢到逾時
	echo "cache_mb=$(du -sm /var/cache | cut -f1)"
	! command -v dnf >/dev/null 2>&1 || dnf clean all >/dev/null 2>&1
	! command -v yum >/dev/null 2>&1 || yum clean all >/dev/null 2>&1
	! command -v zypper >/dev/null 2>&1 || zypper -q clean --all >/dev/null 2>&1
fi
echo "cache_mb_after=$(du -sm /var/cache | cut -f1)"
echo "install=ok sudo=$(sudo -V | sed -n 1p) sh=$(readlink -f "$(command -v sh)")"
echo "tools: $(for t in useradd adduser chpasswd tar visudo flock timeout awk getent; do command -v "$t" || echo "${t}=none"; done | tr '\n' ' ')"
grep -n 'includedir\|secure_path' /etc/sudoers
# 開發靶機的映像預放了同名帳號；測試的初始狀態是沒有這個帳號
! grep -q '^custodexa-exec:' /etc/passwd || userdel -r custodexa-exec
mkdir -p /ehp && : >/ehp/disposable
# 逾時就結束，不讓卡住的測試一直占著主機
/ehp-bin/executorhost.test -test.run '^TestHost' -test.v -test.timeout "${EHP_TIMEOUT:-25m}" "$@"
