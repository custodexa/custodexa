#!/usr/bin/env bash
# 在各發行版的一次性容器內跑主機端腳本的測試，並產生結果表。
#
# 用法：matrix.sh <輸出目錄> [--each-change | 映像...]
#   不給映像時跑全部 13 個，發版前以最終腳本跑一次；--each-change 只跑其中 5 個，每次改腳本都跑。
#   同時最多 MATRIX_JOBS 個；連同其他名稱以 ehp- 開頭的容器，總數最多 MATRIX_TOTAL 個，
#   兩者預設都是 3；映像若是本次拉下來的，跑完即移除。
#   每個映像一個 .log，自帶映像識別、腳本版本、測試執行檔的 SHA-256 與結束碼；
#   結果表只由這些檔產生，之後可以用 summarize.py <輸出目錄> 重建。
# 腳本會改動帳號與 sudo 設定，只在這裡建立的容器內執行，不在本機執行。
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "${here}/../../.." && pwd)
out=${1:?用法：matrix.sh <輸出目錄> [映像...]}
shift
mkdir -p "${out}"
out=$(cd "${out}" && pwd)
images=("$@")
jobs_max=${MATRIX_JOBS:-3}
total_max=${MATRIX_TOTAL:-3}
if [ "${1:-}" = --each-change ]; then
	[ "$#" -eq 1 ] || { echo "--each-change 不能與映像併用" >&2; exit 2; }
	images=(centos:7 ubuntu:20.04 ubuntu:22.04 ubuntu:24.04 alpine:3.20)
fi
case ${1:-} in --each-change) ;; -*) echo "不認得的選項：$1" >&2; exit 2 ;; esac
[ "${#images[@]}" -gt 0 ] || images=(debian:12 debian:11 ubuntu:24.04 ubuntu:22.04 ubuntu:20.04 rockylinux:9 almalinux:8
	centos:7 oraclelinux:9 amazonlinux:2023 amazonlinux:2 opensuse/leap:15.6 alpine:3.20)

pkg=${repo}/backend/internal/executorhost
version=$(cat "${pkg}/script.go" "${pkg}/script_common.sh" "${pkg}/script_deploy.sh" "${pkg}/script_remove.sh" | python3 -c \
	'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])')
bin=$(mktemp -d)
trap 'rm -rf "${bin}"' EXIT
(cd "${repo}" && docker compose exec -T backend sh -c \
	'CGO_ENABLED=0 go test -c -o /tmp/executorhost.test ./internal/executorhost && cat /tmp/executorhost.test && rm /tmp/executorhost.test') >"${bin}/executorhost.test"
chmod 755 "${bin}/executorhost.test"
cp "${here}/run-in-container.sh" "${bin}/"
# Minimal Debian images may lack a CA bundle. Supply public trust anchors only.
for bundle in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
	if [ -s "$bundle" ]; then
		cp "$bundle" "$bin/ca-certificates.crt"
		break
	fi
done
binary=$(shasum -a 256 "${bin}/executorhost.test" | cut -d' ' -f1)

run_one() {
	local image=$1 name log had=0 rc=0
	local -a test_args
	read -r -a test_args <<<"${TEST_ARGS:-}"
	name=$(echo "${image}" | tr '/:' '__')
	log=${out}/${name}.log
	{
		echo "matrix.image=${image}"
		echo "matrix.script=${version}"
		echo "matrix.binary=${binary}"
		echo "matrix.args=${TEST_ARGS:-}"
		echo "matrix.start=$(date '+%Y-%m-%d %H:%M:%S %z')"
	} >"${log}"
	! docker image inspect "${image}" >/dev/null 2>&1 || had=1
	if [ "${had}" = 0 ] && ! docker pull -q "${image}" >>"${log}" 2>&1; then
		echo "matrix.exit=3" >>"${log}"
		return
	fi
	echo "matrix.image_id=$(docker image inspect -f '{{.Id}} {{.Architecture}}' "${image}")" >>"${log}"
	# SYS_ADMIN：掛載點、唯讀與磁碟已滿等情境要在容器內掛暫存檔案系統；LINUX_IMMUTABLE：不可變更的檔案
	# 行程數與記憶體設上限：測試失控時只影響自己的容器
	docker run --rm --name "ehp-${name}" --pids-limit 512 --memory "${MATRIX_MEMORY:-512m}" --cap-add SYS_ADMIN --cap-add LINUX_IMMUTABLE -v "${bin}:/ehp-bin:ro" --entrypoint sh "${image}" \
		/ehp-bin/run-in-container.sh ${test_args[@]+"${test_args[@]}"} >>"${log}" 2>&1 || rc=$?
	echo "matrix.exit=${rc}" >>"${log}"
	[ "${had}" = 1 ] || docker rmi "${image}" >/dev/null 2>&1 || true
}

for image in "${images[@]}"; do
	while [ "$(jobs -rp | wc -l)" -ge "${jobs_max}" ] || [ "$(docker ps -q --filter 'name=^ehp-' | wc -l)" -ge "${total_max}" ]; do sleep 1; done
	run_one "${image}" &
	sleep 2
done
wait
python3 "${here}/summarize.py" "${out}" "${images[@]}"
