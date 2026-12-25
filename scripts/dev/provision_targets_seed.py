#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""開發環境：可用 sudo 的 SSH 靶機所對應的四筆資產（專用帳號的主機佈署測試用）。

子命令：
  seed     建立四筆資產與登入帳號；可重跑，已存在的資產與帳號不重複建立，預設帳號不符時改正。
  clear    清除四筆資產上的專用帳號（只動平台資料；沒有專用帳號的略過）。
  reset    先在兩台靶機執行還原（docker compose exec -T <服務> target-restore），再執行 clear。
  show     列出四筆資產的識別、預設帳號與是否有專用帳號。

四筆資產：每筆都掛上該靶機的四個登入帳號，預設帳號分別為四種之一。

  名稱                         靶機             預設帳號
  dev-sudo-alpine-root         ssh-sudo-alpine  root
  dev-sudo-alpine-pass         ssh-sudo-alpine  prov-pass（sudo 需要密碼）
  dev-sudo-debian-nopass       ssh-sudo-debian  prov-nopass（免密碼 sudo）
  dev-sudo-debian-nosudo       ssh-sudo-debian  prov-nosudo（不能 sudo）

認證（擇一，只從環境變數讀）：
  CUSTODEXA_TOKEN                  Bearer token
  CUSTODEXA_USER、CUSTODEXA_PASS   登入帳密（帳號需有資產與帳號管理權限、沒有第二因子；
                                   clear 另需 asset:executor-manage，不在內建資產管理員範本內）
  CUSTODEXA_BASE                   預設 http://localhost:8080；只接受 localhost、127.0.0.1、::1，其他值直接中止

靶機帳密只用於開發環境，取自開發環境的 Compose 設定，不寫在這支腳本裡。
"""
import json
import os
import pathlib
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def local_base():
    """只接受本機位址：這支腳本帶著開發用帳密與固定的靶機密碼，不得送往其他主機。"""
    raw = os.environ.get("CUSTODEXA_BASE", "http://localhost:8080").rstrip("/")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in LOCAL_HOSTS:
        sys.exit("CUSTODEXA_BASE 只接受 localhost、127.0.0.1 或 ::1，已中止")
    return raw + "/api/v1"


BASE = local_base()

TARGET_USERS = ("root", "prov-nopass", "prov-pass", "prov-nosudo")

DEV_COMPOSE = pathlib.Path(__file__).resolve().parents[2] / "docker-compose.dev.yml"


def target_accounts(host):
    """Read the same service environment Compose supplies at first startup."""
    config = subprocess.check_output(
        ["docker", "compose", "-f", str(DEV_COMPOSE), "config", "--format", "json", host]
    )
    env = json.loads(config)["services"][host]["environment"]
    accounts = {}
    for user in TARGET_USERS:
        key = "TARGET_" + user.upper().replace("-", "_") + "_PASSWORD"
        if not env.get(key):
            sys.exit(f"{host}: missing {key}")
        accounts[user] = env[key]
    return accounts

ASSETS = [
    ("dev-sudo-alpine-root", "ssh-sudo-alpine", "root"),
    ("dev-sudo-alpine-pass", "ssh-sudo-alpine", "prov-pass"),
    ("dev-sudo-debian-nopass", "ssh-sudo-debian", "prov-nopass"),
    ("dev-sudo-debian-nosudo", "ssh-sudo-debian", "prov-nosudo"),
]

TARGET_SERVICES = ["ssh-sudo-alpine", "ssh-sudo-debian"]


class APIError(SystemExit):
    pass


class Client:
    def __init__(self, token=None):
        self.token = token

    def req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(BASE + path, data=data, method=method)
        r.add_header("Content-Type", "application/json")
        if self.token:
            r.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                raw = resp.read().decode()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, raw


def unwrap(j):
    if isinstance(j, dict) and "data" in j:
        return j["data"]
    return j


def expect(status, body, ok, what):
    if status not in ok:
        code = body.get("code") if isinstance(body, dict) else ""
        raise APIError(f"{what}: HTTP {status} {code}")
    return unwrap(body)


def login():
    token = os.environ.get("CUSTODEXA_TOKEN")
    if token:
        return Client(token)
    user, pw = os.environ.get("CUSTODEXA_USER"), os.environ.get("CUSTODEXA_PASS")
    if not user or not pw:
        raise APIError("需要 CUSTODEXA_TOKEN，或 CUSTODEXA_USER 與 CUSTODEXA_PASS")
    st, j = Client().req("POST", "/auth/login", {"username": user, "password": pw})
    d = expect(st, j, (200,), "登入")
    if isinstance(d, dict) and (d.get("mfa_required") or d.get("mfa_enrollment_required")
                                or d.get("password_change_required")):
        raise APIError("登入需要第二因子或改密，請改用 CUSTODEXA_TOKEN")
    tok = d.get("token") if isinstance(d, dict) else None
    if not tok:
        raise APIError("登入回應沒有 token")
    return Client(tok)


def find_asset(c, name):
    st, j = c.req("GET", "/assets?" + urllib.parse.urlencode({"name": name, "page_size": 100}))
    rows = expect(st, j, (200,), f"查詢資產 {name}")
    if isinstance(rows, dict):
        rows = rows.get("items") or rows.get("assets") or []
    hits = [a for a in rows if a.get("name") == name]
    if len(hits) > 1:
        raise APIError(f"名稱 {name} 有 {len(hits)} 筆資產，請先手動處理")
    return hits[0] if hits else None


def list_accounts(c, asset_id):
    st, j = c.req("GET", f"/assets/{asset_id}/accounts")
    rows = expect(st, j, (200,), f"列出資產 {asset_id} 的帳號")
    if isinstance(rows, dict):
        rows = rows.get("items") or rows.get("accounts") or []
    return rows


def seed(c):
    for name, host, default_user in ASSETS:
        passwords = target_accounts(host)
        asset = find_asset(c, name)
        if asset is None:
            st, j = c.req("POST", "/assets", {
                "name": name, "protocol": "ssh", "host": host, "port": 22,
                "username": default_user, "password": passwords[default_user],
                "description": "dev only: sudo SSH target for executor host provisioning tests",
            })
            asset = expect(st, j, (200, 201), f"建立資產 {name}")
            print(f"created asset {name} id={asset['id']}")
        else:
            print(f"exists  asset {name} id={asset['id']}")
        aid = asset["id"]
        accounts = list_accounts(c, aid)
        by_user = {a.get("username"): a for a in accounts}
        for user, pw in passwords.items():
            if user in by_user:
                continue
            st, j = c.req("POST", f"/assets/{aid}/accounts", {"username": user, "password": pw})
            by_user[user] = expect(st, j, (200, 201), f"建立帳號 {name}/{user}")
            print(f"  created account {user}")
        target = by_user[default_user]
        if not target.get("is_default"):
            st, j = c.req("POST", f"/assets/{aid}/accounts/{target['id']}/set-default")
            expect(st, j, (200, 204), f"設定預設帳號 {name}/{default_user}")
            print(f"  set default {default_user}")
        else:
            print(f"  default {default_user} ok")


def clear(c):
    for name, _, _ in ASSETS:
        asset = find_asset(c, name)
        if asset is None:
            print(f"missing asset {name}（先跑 seed）")
            continue
        st, j = c.req("DELETE", f"/assets/{asset['id']}/executor")
        if st in (200, 204):
            print(f"cleared executor on {name}")
        elif st == 404:
            print(f"no executor on {name}")
        else:
            expect(st, j, (200, 204, 404), f"清除 {name} 的專用帳號")


def restore_targets():
    for svc in TARGET_SERVICES:
        rc = subprocess.call(["docker", "compose", "exec", "-T", svc, "target-restore"])
        if rc != 0:
            raise APIError(f"{svc} 還原失敗（結束碼 {rc}）")


def show(c):
    for name, host, default_user in ASSETS:
        asset = find_asset(c, name)
        if asset is None:
            print(f"{name}: missing")
            continue
        accounts = list_accounts(c, asset["id"])
        default = [a.get("username") for a in accounts if a.get("is_default")]
        st, j = c.req("GET", f"/assets/{asset['id']}/executor")
        ex = unwrap(j) if st == 200 else {}
        executor = ex.get("username") if isinstance(ex, dict) and ex.get("configured") else "none"
        print(f"{name}: id={asset['id']} host={host} default={default} "
              f"accounts={sorted(a.get('username') for a in accounts)} executor={executor}")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("seed", "clear", "reset", "show"):
        print(__doc__)
        return 2
    cmd = sys.argv[1]
    if cmd == "reset":
        restore_targets()
    c = login()
    {"seed": seed, "clear": clear, "reset": clear, "show": show}[cmd](c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
