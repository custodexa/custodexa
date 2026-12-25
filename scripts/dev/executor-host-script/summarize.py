#!/usr/bin/env python3
"""由各發行版的測試輸出產生結果表：每格為通過、失敗、環境未就緒或未執行。

用法：summarize.py <輸出目錄> [映像...]；不給映像時列出目錄內全部輸出檔。
每一列的版本、測試執行檔雜湊與結束碼都讀自該列的輸出檔，不取目前工作樹的內容。"""
import pathlib
import re
import sys

out = pathlib.Path(sys.argv[1])
wanted = sys.argv[2:]
COLUMNS = [
    "TestHostDeployState", "TestHostRedeployAdopted", "TestHostDeployRefusals", "TestHostDeploySourceMatches",
    "TestHostNameServiceFlag", "TestHostScriptRevalidatesParams", "TestHostScriptChecksFixedValues", "TestHostDeployWriteFailures", "TestHostScriptSurvivesStdinReaders",
    "TestHostRemoveCreated", "TestHostRemoveCreatedRefusals", "TestHostRemoveSystemDirectory",
    "TestHostRemoveAdopted", "TestHostRemoveAdoptedRefusals",
    "TestHostHomeUnavailable", "TestHostResumeHalfMade", "TestHostToolLeftovers", "TestHostEmptyRuleFile", "TestHostRuleFileModes",
    "TestHostAdoptUnwritableKeys", "TestHostKeyFileNotFlushed", "TestHostKeyFileReplaced", "TestHostKeyFileSwappedWhileReading", "TestHostKeyFileTooLarge", "TestHostKeyFileReadOnce", "TestHostKeyFileIncomplete", "TestHostKeyPathReplaced", "TestHostKeyRenameReplaced", "TestHostKeyRenameSameInode", "TestHostRenameUnsupported", "TestHostStartupOutput", "TestHostStartupReadsScript", "TestHostToolBackgroundProcess",
    "TestHostToolIgnoresTerm", "TestHostInterrupted", "TestHostRemoveMarkerOnly", "TestHostRemoveResidue",
    "TestHostRemoveSharedThroughLink", "TestHostRemoveSharedEntries", "TestHostScriptNeedsEveryValue",
]


def cell(results, name, rc):
    """一格只看葉子測試；沒有任何結果就是未執行，不當成通過。"""
    if rc == 3:
        return "環境未就緒"
    own = {k: v for k, v in results.items() if k == name or k.startswith(name + "/")}
    leaves = [v for k, v in own.items() if not any(o.startswith(k + "/") for o in own)]
    if not leaves:
        return "未執行"
    count = {s: leaves.count(s) for s in ("PASS", "FAIL", "SKIP")}
    if count["FAIL"] or own.get(name) != "PASS" and not count["SKIP"]:
        return f"失敗 {count['FAIL']}/{len(leaves)}"
    if count["SKIP"]:
        return f"通過 {count['PASS']}、未執行 {count['SKIP']}"
    return f"通過 {count['PASS']}"


def field(log, name):
    found = re.findall(rf"^matrix\.{name}=(.*)$", log, re.M)
    return found[-1] if found else None


logs = {}
for path in sorted(out.glob("*.log")):
    text = path.read_text(errors="replace")
    if field(text, "image"):
        logs[field(text, "image")] = text

print("| 映像 | 腳本版本 | 測試執行檔 | sudo | sh | 結束碼 | " + " | ".join(c.removeprefix("TestHost") for c in COLUMNS) + " |")
print("|" + "---|" * (len(COLUMNS) + 6))
images = wanted or list(logs)
for image in images:
    log = logs.get(image, "")
    code = field(log, "exit")
    rc = int(code) if code else None
    results = {m[2]: m[1] for m in re.finditer(r"^\s*--- (PASS|FAIL|SKIP): (\S+)", log, re.M)}
    sudo = re.search(r"sudo=Sudo version (\S+)", log)
    shell = re.search(r" sh=(\S+)", log)
    head = [image, field(log, "script") or "-", (field(log, "binary") or "-")[:12], sudo[1] if sudo else "-", shell[1] if shell else "-", code or "沒有結束碼"]
    print("| " + " | ".join(head + [cell(results, c, rc) for c in COLUMNS]) + " |")

print("\n腳本版本＝script.go 與三個 .sh 依序串接的 SHA-256 前 12 碼；測試執行檔＝SHA-256 前 12 碼，全長在各輸出檔。")
for name, label in (("script", "腳本版本"), ("binary", "測試執行檔")):
    seen = {field(logs.get(i, ""), name) for i in images}
    if len(seen) > 1:
        print(f"注意：各列的{label}不同，不能當成同一版的結果。")
