#!/usr/bin/env python3
"""AOL + Yahoo mail collector: polls IMAP every 60s, serves a simple web inbox.
Stdlib only. Config in config.json next to this file (see config.example.json).
"""
import email
import base64
import hashlib
import hmac
import html
import http.client
import gzip
import imaplib
import json
import os
import re
import smtplib
import sqlite3
from email.message import EmailMessage
import urllib.parse
import urllib.request
import threading
import time
from datetime import datetime, timedelta, timezone
from email.header import decode_header
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
DB_PATH = os.path.join(BASE, "mail.db")

with open(CONFIG_PATH, encoding="utf-8") as f:
    CFG = json.load(f)

SEED_ACCOUNTS = CFG.get("accounts", [])  # initial accounts, moved into DB on first run

IMAP_HOSTS = {
    "aol.com": "imap.aol.com",
    "yahoo.com": "imap.mail.yahoo.com",
    "yahoo.com.tw": "imap.mail.yahoo.com",
    "gmail.com": "imap.gmail.com",
    "outlook.com": "outlook.office365.com",
    "hotmail.com": "outlook.office365.com",
    "live.com": "outlook.office365.com",
    "qq.com": "imap.qq.com",
    "163.com": "imap.163.com",
    "126.com": "imap.126.com",
    "vip.163.com": "imap.vip.163.com",
    "vip.126.com": "imap.vip.126.com",
    "yeah.net": "imap.yeah.net",
    "188.com": "imap.188.com",
    "icloud.com": "imap.mail.me.com",
    "me.com": "imap.mail.me.com",
}

SMTP_HOSTS = {  # domain -> (host, port, use_ssl)
    "aol.com": ("smtp.aol.com", 465, True),
    "yahoo.com": ("smtp.mail.yahoo.com", 465, True),
    "yahoo.com.tw": ("smtp.mail.yahoo.com", 465, True),
    "gmail.com": ("smtp.gmail.com", 465, True),
    "outlook.com": ("smtp.office365.com", 587, False),
    "hotmail.com": ("smtp.office365.com", 587, False),
    "live.com": ("smtp.office365.com", 587, False),
    "qq.com": ("smtp.qq.com", 465, True),
    "163.com": ("smtp.163.com", 465, True),
    "126.com": ("smtp.126.com", 465, True),
    "vip.163.com": ("smtp.vip.163.com", 465, True),
    "vip.126.com": ("smtp.vip.126.com", 465, True),
    "yeah.net": ("smtp.yeah.net", 465, True),
    "188.com": ("smtp.188.com", 465, True),
    "icloud.com": ("smtp.mail.me.com", 587, False),
    "me.com": ("smtp.mail.me.com", 587, False),
}

KEY_PATH = os.path.join(BASE, "secret.key")


def _load_key():
    """Encryption key for stored app passwords, kept in its own 0600 file."""
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return base64.b64decode(f.read().strip())
    key = os.urandom(32)
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(base64.b64encode(key))
    return key


_KEY = _load_key()


def _keystream(nonce, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac.new(_KEY, nonce + counter.to_bytes(4, "big"),
                        hashlib.sha256).digest()
        counter += 1
    return out[:length]


def encrypt_secret(plain):
    data = plain.encode("utf-8")
    nonce = os.urandom(16)
    cipher = bytes(a ^ b for a, b in zip(data, _keystream(nonce, len(data))))
    tag = hmac.new(_KEY, b"tag" + nonce + cipher, hashlib.sha256).digest()[:16]
    return "enc:v1:" + base64.b64encode(nonce + tag + cipher).decode()


def decrypt_secret(stored):
    if not stored.startswith("enc:v1:"):
        return stored  # legacy plaintext, migrated on startup
    raw = base64.b64decode(stored[7:])
    nonce, tag, cipher = raw[:16], raw[16:32], raw[32:]
    expect = hmac.new(_KEY, b"tag" + nonce + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expect):
        raise ValueError("stored password failed integrity check")
    data = bytes(a ^ b for a, b in zip(cipher, _keystream(nonce, len(cipher))))
    return data.decode("utf-8")


def load_accounts():
    conn = db()
    rows = conn.execute(
        "SELECT name,label,host,user,password,auth,client_id,COALESCE(tg_notify,0)"
        " FROM accounts ORDER BY sort, id").fetchall()
    conn.close()
    return [{"name": r[0], "label": r[1], "host": r[2], "user": r[3],
             "password": decrypt_secret(r[4]), "auth": r[5] or "password",
             "client_id": r[6] or "", "tg_notify": bool(r[7])} for r in rows]


# --- Outlook / Microsoft OAuth2（IMAP 密码登录已被微软停用） ---
# 用 Microsoft Graph 收发 Outlook 邮件，不走 IMAP：新号 IMAP 开关
# 没开/没生效时 IMAP 报 authenticated but not connected，Graph 不受影响。
MS_SCOPE = ("https://graph.microsoft.com/Mail.Read "
            "https://graph.microsoft.com/Mail.Send offline_access")
MS_GRAPH_SCOPE = MS_SCOPE
MS_BASE = "https://login.microsoftonline.com/consumers/oauth2/v2.0"
oauth_pending = {}

_token_lock = threading.Lock()
_token_cache = {}  # (acct_name, scope) -> (access_token, expires_at)
_graph_unsupported = set()  # acct_name known to lack Graph permission
_graph_folder_state = {}  # (acct_name, folder_id) -> (total_count, unread_count)
_graph_tls = threading.local()

_acct_locks_guard = threading.Lock()
_acct_locks = {}
_imap_pool = {}  # acct_name -> (imap_conn, host, user, last_used)
_imap_folders_cache = {}  # acct_name -> (folders_list, fetched_at)
_imap_folder_state = {}  # (acct_name, folder) -> (uidnext, messages)


def _get_acct_lock(name):
    with _acct_locks_guard:
        lk = _acct_locks.get(name)
        if lk is None:
            lk = threading.Lock()
            _acct_locks[name] = lk
        return lk


def ms_post(path, params):
    data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(MS_BASE + path, data=data)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return json.loads(e.read().decode() or "{}")


def ms_refresh(acct, scope="https://outlook.office.com/IMAP.AccessAsUser.All offline_access"):
    """用 refresh token 换 access token，内存缓存未过期 token，轮换后的 refresh token 存回 DB。"""
    cache_key = (acct["name"], scope)
    now = time.time()
    with _token_lock:
        cached = _token_cache.get(cache_key)
        if cached and cached[1] - now > 300:
            return cached[0]

    tok = ms_post("/token", {
        "client_id": acct["client_id"], "grant_type": "refresh_token",
        "refresh_token": acct["password"], "scope": scope})
    if "access_token" not in tok:
        raise RuntimeError("Outlook 授权已失效，请删除后重新添加："
                           + str(tok.get("error_description", tok))[:200])
    expires_at = now + int(tok.get("expires_in", 3600))
    with _token_lock:
        _token_cache[cache_key] = (tok["access_token"], expires_at)
    new_refresh = tok.get("refresh_token")
    if new_refresh and new_refresh != acct["password"]:
        conn = db()
        try:
            conn.execute("UPDATE accounts SET password=? WHERE name=?",
                         (encrypt_secret(new_refresh), acct["name"]))
            conn.commit()
        finally:
            conn.close()
    return tok["access_token"]


def imap_xoauth2(imap, user, access_token):
    auth = f"user={user}\x01auth=Bearer {access_token}\x01\x01".encode()
    imap.authenticate("XOAUTH2", lambda _: auth)


def _get_graph_conn():
    conn = getattr(_graph_tls, "conn", None)
    if conn is None:
        conn = http.client.HTTPSConnection("graph.microsoft.com", timeout=20)
        _graph_tls.conn = conn
    return conn


def graph_req(access_token, path, payload=None):
    body_bytes = json.dumps(payload).encode() if payload is not None else None
    method = "POST" if payload is not None else "GET"
    headers = {
        "Authorization": "Bearer " + access_token,
        "Content-Type": "application/json",
        "Connection": "keep-alive",
    }
    for attempt in range(2):
        hconn = _get_graph_conn()
        try:
            hconn.request(method, "/v1.0" + path, body=body_bytes, headers=headers)
            resp = hconn.getresponse()
            raw = resp.read().decode(errors="replace")
            if resp.status >= 400:
                raise RuntimeError(f"Graph 请求失败 {resp.status}: {raw[:300]}")
            return json.loads(raw) if raw else {}
        except (http.client.HTTPException, OSError):
            try:
                hconn.close()
            except Exception:
                pass
            _graph_tls.conn = None
            if attempt == 1:
                raise


def fetch_graph(acct, conn):
    """Outlook OAuth 账号走 Graph 收所有文件夹，跳过无变化文件夹并按需拉正文。"""
    token = ms_refresh(acct, MS_GRAPH_SCOPE)
    known = {r[0] for r in conn.execute(
        "SELECT uid FROM mails WHERE account=?", (acct["name"],))}
    known |= {r[0] for r in conn.execute(
        "SELECT uid FROM deleted_mails WHERE account=?", (acct["name"],))}
    folders = graph_req(
        token, "/me/mailFolders?$top=50&$select=id,displayName,totalItemCount,unreadItemCount"
    ).get("value", [])
    new = 0
    for folder in folders:
        fid = folder["id"]
        fname = folder.get("displayName") or fid
        total_cnt = folder.get("totalItemCount")
        unread_cnt = folder.get("unreadItemCount")
        fkey = (acct["name"], fid)
        if total_cnt == 0:
            _graph_folder_state[fkey] = (0, 0)
            continue
        if fkey in _graph_folder_state and _graph_folder_state[fkey] == (total_cnt, unread_cnt):
            continue

        limit = 50 if fname.lower() in ("inbox", "收件箱") else 30
        q_ids = urllib.parse.urlencode({
            "$top": limit, "$orderby": "receivedDateTime desc", "$select": "id"})
        id_rows = graph_req(
            token, f"/me/mailFolders/{fid}/messages?{q_ids}").get("value", [])
        missing_ids = [m["id"] for m in id_rows if ("graph:" + m["id"]) not in known]
        if not missing_ids:
            _graph_folder_state[fkey] = (total_cnt, unread_cnt)
            continue

        if len(missing_ids) <= 3:
            msgs = [
                graph_req(token, f"/me/messages/{mid}?$select=id,subject,from,receivedDateTime,body")
                for mid in missing_ids
            ]
        else:
            q = urllib.parse.urlencode({
                "$top": limit, "$orderby": "receivedDateTime desc",
                "$select": "id,subject,from,receivedDateTime,body"})
            msgs = graph_req(
                token, f"/me/mailFolders/{fid}/messages?{q}").get("value", [])

        for m in msgs:
            uid_s = "graph:" + m["id"]
            if uid_s in known:
                continue
            frm = (m.get("from") or {}).get("emailAddress") or {}
            sender = frm.get("name") or ""
            if frm.get("address"):
                sender = f"{sender} <{frm['address']}>" if sender else frm["address"]
            try:
                date = datetime.strptime(
                    m["receivedDateTime"], "%Y-%m-%dT%H:%M:%SZ") + timedelta(hours=8)
                date = date.strftime("%Y-%m-%d %H:%M")
            except Exception:
                date = m.get("receivedDateTime", "")
            subj = m.get("subject") or "(无主题)"
            body = (m.get("body") or {}).get("content") or "(无正文)"
            is_html = 1 if ((m.get("body") or {}).get("contentType") or "").lower() == "html" else 0
            cur = conn.execute(
                "INSERT OR IGNORE INTO mails(account,uid,sender,subject,date,body,is_html,fetched_at,folder)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (acct["name"], uid_s, sender, subj,
                 date, body, is_html,
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S"), fname))
            if acct.get("tg_notify") and cur.rowcount == 1:
                notify_new_mail(acct, sender, subj, fname, body, is_html)
            known.add(uid_s)
            new += 1
        conn.commit()
        _graph_folder_state[fkey] = (total_cnt, unread_cnt)
    return new


def send_mail(acct, to, subject, body):
    if acct.get("auth") == "oauth":
        try:
            token = ms_refresh(acct, MS_GRAPH_SCOPE)
        except RuntimeError as e:
            if "unauthorized" not in str(e) and "AADSTS" not in str(e):
                raise
            token = None  # 旧授权没 Graph 权限，走下面 SMTP
        if token:
            graph_req(token, "/me/sendMail", {"message": {
                "subject": subject,
                "body": {"contentType": "Text", "content": body},
                "toRecipients": [{"emailAddress": {"address": a.strip()}}
                                 for a in to.split(",") if a.strip()]}})
            return
    domain = acct["user"].rsplit("@", 1)[-1].lower()
    if domain not in SMTP_HOSTS:
        raise RuntimeError(f"不知道 {domain} 的 SMTP 服务器")
    host, port, use_ssl = SMTP_HOSTS[domain]
    msg = EmailMessage()
    msg["From"] = acct["user"]
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    if use_ssl:
        smtp = smtplib.SMTP_SSL(host, port, timeout=30)
    else:
        smtp = smtplib.SMTP(host, port, timeout=30)
        smtp.ehlo()
        smtp.starttls()
        smtp.ehlo()  # TLS 后必须重新 EHLO，否则 Outlook 报 Send hello first
    try:
        if acct.get("auth") == "oauth":
            token = ms_refresh(
                acct, "https://outlook.office.com/SMTP.Send offline_access")
            auth = base64.b64encode(
                f"user={acct['user']}\x01auth=Bearer {token}\x01\x01".encode()
            ).decode()
            code, resp = smtp.docmd("AUTH", "XOAUTH2 " + auth)
            if code != 235:
                raise RuntimeError(
                    "Outlook 发信授权失败（可能需要删除后重新添加授权，"
                    f"新授权包含发信权限）：{code} {resp.decode(errors='replace')[:200]}")
        else:
            smtp.login(acct["user"], acct["password"])
        smtp.send_message(msg)
    finally:
        try:
            smtp.quit()
        except Exception:
            pass
WEB_PASSWORD = CFG["web_password"]
PORT = int(CFG.get("port", 8765))
POLL_SECONDS = int(CFG.get("poll_seconds", 60))

AVATAR_COLORS = ["#7b1fa2", "#1976d2", "#388e3c", "#f57c00", "#c2185b",
                 "#0097a7", "#5d4037", "#455a64", "#d32f2f", "#303f9f"]

fetch_lock = threading.Lock()
last_fetch = {"time": None, "result": "尚未收取"}


def init_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS mails(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account TEXT, uid TEXT, sender TEXT, subject TEXT,
            date TEXT, body TEXT, is_html INTEGER, fetched_at TEXT,
            UNIQUE(account, uid))"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS accounts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE, label TEXT, host TEXT, user TEXT, password TEXT)"""
    )
    if conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0:
        for acct in SEED_ACCOUNTS:
            conn.execute(
                "INSERT OR IGNORE INTO accounts(name,label,host,user,password)"
                " VALUES(?,?,?,?,?)",
                (acct["name"], acct.get("label", acct["name"]), acct["host"],
                 acct["user"], encrypt_secret(acct["password"])))
        conn.commit()
    for row_id, stored in conn.execute(
            "SELECT id,password FROM accounts").fetchall():
        if stored and not stored.startswith("enc:v1:"):
            conn.execute("UPDATE accounts SET password=? WHERE id=?",
                         (encrypt_secret(stored), row_id))
    acols = [r[1] for r in conn.execute("PRAGMA table_info(accounts)")]
    if "auth" not in acols:
        conn.execute("ALTER TABLE accounts ADD COLUMN auth TEXT DEFAULT 'password'")
    if "client_id" not in acols:
        conn.execute("ALTER TABLE accounts ADD COLUMN client_id TEXT")
    if "sort" not in acols:
        conn.execute("ALTER TABLE accounts ADD COLUMN sort INTEGER")
    if "tg_notify" not in acols:
        conn.execute("ALTER TABLE accounts ADD COLUMN tg_notify INTEGER DEFAULT 0")
    conn.execute("UPDATE accounts SET sort=id WHERE sort IS NULL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS deleted_mails("
        "account TEXT, uid TEXT, PRIMARY KEY(account, uid))")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(mails)")]
    if "translated" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN translated TEXT")
    if "is_read" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN is_read INTEGER DEFAULT 0")
    if "starred" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN starred INTEGER DEFAULT 0")
    if "folder" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN folder TEXT DEFAULT 'INBOX'")
    if "msgid" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN msgid TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_mails_date"
                 " ON mails(date DESC, id DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_mails_account_date"
                 " ON mails(account, date DESC, id DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_mails_account_msgid"
                 " ON mails(account, msgid)")
    conn.commit()
    conn.close()


def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _safe_decode(data, charset):
    try:
        return data.decode(charset or "utf-8", errors="replace")
    except (LookupError, UnicodeError):
        return data.decode("utf-8", errors="replace")


def decode_str(value):
    if not value:
        return ""
    parts = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            parts.append(_safe_decode(chunk, charset))
        else:
            parts.append(chunk)
    return "".join(parts)


def extract_body(msg):
    html_body, text_body = None, None
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            text = _safe_decode(payload, part.get_content_charset())
            if ctype == "text/html" and html_body is None:
                html_body = text
            elif ctype == "text/plain" and text_body is None:
                text_body = text
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            text = _safe_decode(payload, msg.get_content_charset())
            if msg.get_content_type() == "text/html":
                html_body = text
            else:
                text_body = text
    if html_body is not None:
        return html_body, 1
    return text_body or "(无正文)", 0



def imap_id(imap):
    """网易 163/126 要求登录后先发 ID 命令，否则 SELECT 被拒。"""
    try:
        imaplib.Commands.setdefault("ID", ("NONAUTH", "AUTH", "SELECTED"))
        imap._simple_command(
            "ID", '("name" "mail-collector" "version" "1.0" '
                  '"vendor" "mail-collector" "support-email" "admin@example.com")')
    except Exception:
        pass

def decode_folder(name):
    """IMAP 文件夹名是 modified UTF-7（如 &UXZO1mWHTvZZOQ- = 收件箱）。"""
    out, i = [], 0
    while i < len(name):
        if name[i] == "&":
            j = name.find("-", i)
            if j == -1:
                out.append(name[i:]); break
            chunk = name[i + 1:j]
            if not chunk:
                out.append("&")
            else:
                b64 = chunk.replace(",", "/")
                b64 += "=" * (-len(b64) % 4)
                try:
                    out.append(base64.b64decode(b64).decode("utf-16-be"))
                except Exception:
                    out.append(name[i:j + 1])
            i = j + 1
        else:
            out.append(name[i]); i += 1
    return "".join(out)


def _imap_connect(acct):
    """复用未过期的 IMAP 连接，失效时自动重连。"""
    name = acct["name"]
    pooled = _imap_pool.get(name)
    now = time.time()
    if pooled is not None:
        imap, p_host, p_user, last_used = pooled
        if p_host == acct["host"] and p_user == acct["user"] and now - last_used < 180:
            try:
                typ, _ = imap.noop()
                if typ == "OK":
                    return imap
            except Exception:
                pass
        try:
            imap.logout()
        except Exception:
            pass
        _imap_pool.pop(name, None)

    imap = imaplib.IMAP4_SSL(acct["host"], 993, timeout=15)
    try:
        imap_id(imap)
        if acct.get("auth") == "oauth":
            imap_xoauth2(imap, acct["user"], ms_refresh(acct))
        else:
            imap.login(acct["user"], acct["password"])
        imap_id(imap)
    except Exception:
        try:
            imap.logout()
        except Exception:
            pass
        raise
    _imap_pool[name] = (imap, acct["host"], acct["user"], now)
    return imap


def _imap_get_folders(acct, imap):
    name = acct["name"]
    now = time.time()
    cached = _imap_folders_cache.get(name)
    if cached and now - cached[1] < 600:
        return cached[0]
    folders = ["INBOX"]
    try:
        typ, lst = imap.list()
        if typ == "OK" and lst:
            for item in lst:
                line = item.decode(errors="replace") if isinstance(item, bytes) else str(item)
                if "\\Noselect" in line or "\\All" in line:
                    continue
                m = re.search(r'"([^"]+)"\s*$', line) or re.search(r'(\S+)\s*$', line)
                if m:
                    decoded = decode_folder(m.group(1)).strip().lower()
                    if decoded in ("inbox", "收件箱", "其他文件夹"):
                        continue
                    if m.group(1) not in folders:
                        folders.append(m.group(1))
    except Exception:
        pass
    _imap_folders_cache[name] = (folders, now)
    return folders


def _imap_status(imap, folder):
    try:
        typ, resp = imap.status(f'"{folder}"', "(UIDNEXT MESSAGES)")
        if typ == "OK" and resp and resp[0]:
            s = resp[0].decode(errors="replace") if isinstance(resp[0], bytes) else str(resp[0])
            m_uid = re.search(r'UIDNEXT\s+(\d+)', s, re.I)
            m_msg = re.search(r'MESSAGES\s+(\d+)', s, re.I)
            if m_uid and m_msg:
                return (int(m_uid.group(1)), int(m_msg.group(1)))
    except Exception:
        pass
    return None


def _save_imap_msg(conn, acct, folder, uid_s, raw_bytes, known, known_msgids):
    msg = email.message_from_bytes(raw_bytes)
    msgid = (msg.get("Message-ID") or "").strip()
    if msgid and msgid in known_msgids:
        return 0
    body, is_html = extract_body(msg)
    try:
        dt = parsedate_to_datetime(msg.get("Date", ""))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone(timedelta(hours=8)))
        date = dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        date = msg.get("Date", "")
    sender = decode_str(msg.get("From", ""))
    subj = decode_str(msg.get("Subject", "(无主题)"))
    f_decoded = decode_folder(folder)
    cur = conn.execute(
        "INSERT OR IGNORE INTO mails(account,uid,sender,subject,date,body,is_html,fetched_at,folder,msgid)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        (acct["name"], uid_s, sender, subj, date, body, is_html,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
         f_decoded, msgid or None))
    if acct.get("tg_notify") and cur.rowcount == 1:
        notify_new_mail(acct, sender, subj, f_decoded, body, is_html)
    known.add(uid_s)
    if msgid:
        known_msgids.add(msgid)
    return 1


def fetch_account(acct, conn):
    name = acct["name"]
    if acct.get("auth") == "oauth" and name not in _graph_unsupported:
        try:
            return fetch_graph(acct, conn)
        except RuntimeError as e:
            if "unauthorized" not in str(e) and "AADSTS" not in str(e):
                raise
            _graph_unsupported.add(name)

    for attempt in range(2):
        imap = _imap_connect(acct)
        try:
            new = 0
            folders = _imap_get_folders(acct, imap)
            known = {r[0] for r in conn.execute(
                "SELECT uid FROM mails WHERE account=?", (name,))}
            known |= {r[0] for r in conn.execute(
                "SELECT uid FROM deleted_mails WHERE account=?", (name,))}
            known_msgids = {r[0] for r in conn.execute(
                "SELECT msgid FROM mails WHERE account=? AND msgid IS NOT NULL",
                (name,))}
            for folder in folders:
                st = _imap_status(imap, folder)
                fkey = (name, folder)
                if st is not None:
                    if st[1] == 0:
                        _imap_folder_state[fkey] = st
                        continue
                    if fkey in _imap_folder_state and _imap_folder_state[fkey] == st:
                        continue
                try:
                    typ, _ = imap.select(f'"{folder}"', readonly=True)
                except Exception:
                    continue
                if typ != "OK":
                    continue
                status, data = imap.uid("search", None, "ALL")
                if status != "OK" or not data or not data[0]:
                    if st is not None:
                        _imap_folder_state[fkey] = st
                    continue
                limit = 50 if folder == "INBOX" else 30
                new_uids = []
                for uid in data[0].split()[-limit:]:
                    uid_str = uid.decode()
                    uid_s = uid_str if folder == "INBOX" else f"{folder}:{uid_str}"
                    if uid_s not in known:
                        new_uids.append((uid, uid_s))
                if new_uids:
                    uid_map = {u.decode(): us for u, us in new_uids}
                    batch_arg = b",".join(u for u, _ in new_uids)
                    status, msg_data = imap.uid("fetch", batch_arg, "(RFC822)")
                    fetched_any = False
                    if status == "OK" and msg_data:
                        for item in msg_data:
                            if not isinstance(item, tuple) or len(item) < 2:
                                continue
                            hdr = item[0].decode(errors="replace") if isinstance(item[0], bytes) else str(item[0])
                            m_uid = re.search(r'UID\s+(\d+)', hdr, re.I)
                            if m_uid and m_uid.group(1) in uid_map:
                                new += _save_imap_msg(conn, acct, folder, uid_map[m_uid.group(1)], item[1], known, known_msgids)
                                fetched_any = True
                    if not fetched_any:
                        for uid, uid_s in new_uids:
                            if uid_s in known:
                                continue
                            st_one, md_one = imap.uid("fetch", uid, "(RFC822)")
                            if st_one == "OK" and md_one and isinstance(md_one[0], tuple):
                                new += _save_imap_msg(conn, acct, folder, uid_s, md_one[0][1], known, known_msgids)
                    conn.commit()
                if st is not None:
                    _imap_folder_state[fkey] = st
            _imap_pool[name] = (imap, acct["host"], acct["user"], time.time())
            return new
        except (imaplib.IMAP4.abort, OSError):
            _imap_pool.pop(name, None)
            try:
                imap.logout()
            except Exception:
                pass
            if attempt == 1:
                raise
    return 0


def _run_one_account(acct):
    lk = _get_acct_lock(acct["name"])
    with lk:
        conn = db()
        try:
            return f"{acct['name']} +{fetch_account(acct, conn)}"
        except Exception as e:
            return f"{acct['name']} 失败: {e}"
        finally:
            conn.close()


def fetch_all(only=None):
    accts = [a for a in load_accounts()
             if not only or a["name"] == only or a["user"] == only]
    if only:
        if not accts:
            return f"未找到账号 {only}"
        res = "，".join(_run_one_account(a) for a in accts)
        last_fetch["time"] = datetime.now().strftime("%H:%M:%S")
        last_fetch["result"] = res
        return res

    if not fetch_lock.acquire(blocking=False):
        return "正在收取中"
    try:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=max(1, min(20, len(accts)))) as pool:
            results = list(pool.map(_run_one_account, accts))
        last_fetch["time"] = datetime.now().strftime("%H:%M:%S")
        last_fetch["result"] = "，".join(results)
        return last_fetch["result"]
    finally:
        fetch_lock.release()


def html_to_text(s):
    s = re.sub(r"(?is)<(head|script|style).*?>.*?</\1>", " ", s)
    s = re.sub(r"(?is)<!--.*?-->", " ", s)
    s = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", s)
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"<[^>]*$", " ", s)
    s = html.unescape(s)
    s = re.sub(r"[\u200b-\u200f\ufeff\xa0]+", " ", s)
    return re.sub(r"[ \t]+", " ", re.sub(r"\n\s*\n+", "\n\n", s)).strip()


_OTP_KW_LIST = [
    # 中文（简/繁）
    "一次性验证码", "一次性驗證碼", "一次性密码", "一次性密碼", "一次性代码", "一次性代碼",
    "验证码", "驗證碼", "校验码", "校驗碼", "动态码", "動態碼",
    "安全码", "安全碼", "登录码", "登入碼", "确认码", "確認碼", "代码", "代碼",
    # English
    r"login\s*otp\s*code", r"otp\s*code", "otp", r"verification\s*code",
    r"security\s*code", r"sign-?in\s*code", r"login\s*code", r"single-?use\s*code",
    r"one-?time\s*(?:code|passcode|password)", r"temporary\s*(?:login\s*)?code",
    r"confirmation\s*code", r"confirm\s*code", r"auth(?:entication)?\s*code",
    r"two-factor\s*code", r"2fa\s*code", r"verify\s*code", "passcode", r"pin\s*code", "code",
    # 日本語 / 한국어
    "認証コード", "確認コード", "ログインコード", "セキュリティコード", "ワンタイムパスワード", "コード",
    "인증번호", "인증코드", "보안코드", "확인코드", r"일회용\s*코드", r"로그인\s*코드",
    # Français
    r"code\s+à\s+usage\s+unique", r"code\s+de\s+vérification", r"code\s+de\s+sécurité",
    r"code\s+de\s+connexion", r"code\s+de\s+confirmation", r"code\s+unique",
    # Deutsch
    "bestätigungscode", "sicherheitscode", "einmalcode", "anmeldecode",
    "verifizierungscode", "prüfcode",
    # Español / Português
    r"código\s+de\s+verificación", r"código\s+de\s+seguridad", r"código\s+de\s+un\s+solo\s+uso",
    r"código\s+de\s+acceso", r"código\s+de\s+confirmación", r"código\s+único",
    r"código\s+de\s+verificação", r"código\s+de\s+segurança", "código", "codigo",
    # Italiano
    r"codice\s+di\s+verifica", r"codice\s+di\s+sicurezza", r"codice\s+monouso",
    r"codice\s+di\s+accesso", r"codice\s+di\s+conferma", "codice",
    # Čeština / Slovenčina (.cz/.sk)
    r"ověřovací\s+kód", r"bezpečnostní\s+kód", r"jednorázový\s+kód",
    r"přihlašovací\s+kód", r"potvrzovací\s+kód", r"overovací\s+kód", "kód",
    # Türkçe (.com.tr)
    r"doğrulama\s+kodu(?:nuz)?", r"güvenlik\s+kodu(?:nuz)?", r"tek\s+kullanımlık\s+kod",
    r"giriş\s+kodu(?:nuz)?", r"onay\s+kodu(?:nuz)?", "kodunuz", "kodu", "kod",
    # Magyar (.hu)
    r"ellenőrző\s+kód(?:ja)?", r"biztonsági\s+kód(?:ja)?", r"egyszer\s+használatos\s+kód",
    r"bejelentkezési\s+kód(?:ja)?", r"megerősítő\s+kód(?:ja)?", "kódja",
    # Polski / Nederlands / Română / Nordics / Suomi
    r"kod\s+weryfikacyjny", r"kod\s+bezpieczeństwa", r"kod\s+jednorazowy", r"kod\s+logowania",
    "verificatiecode", "beveiligingscode", r"eenmalige\s+code", "inlogcode", "bevestigingscode",
    r"cod\s+de\s+verificare", r"cod\s+de\s+securitate", r"cod\s+unic", r"cod\s+de\s+confirmare",
    "bekræftelseskode", "sikkerhedskode", "engangskode", "engångskod", "verifieringskod",
    "säkerhetskod", "bekreftelseskode", "sikkerhetskode", "kode",
    "vahvistuskoodi", "suojakoodi", "kertakäyttökoodi", "koodi",
    # Ελληνικά (.com.gr) / Русский / Українська
    r"κωδικός\s+επαλήθευσης", r"κωδικός\s+ασφαλείας", r"κωδικός\s+μίας\s+χρήσης",
    r"κωδικός\s+εισόδου", "κωδικός",
    r"код\s+подтверждения", r"код\s+безопасности", r"одноразовый\s+код",
    r"код\s+доступа", r"код\s+входа", r"код\s+підтвердження", "код",
    # Tiếng Việt (.com.vn) / ไทย (.co.th) / Bahasa / العربية / עברית
    r"mã\s+xác\s+minh", r"mã\s+xác\s+nhận", r"mã\s+bảo\s+mật", r"mã\s+đăng\s+nhập", r"mã\s+một\s+lần",
    "รหัสยืนยัน", "รหัสความปลอดภัย", "รหัสผ่านใช้ครั้งเดียว", "รหัส",
    r"kode\s+verifikasi", r"kode\s+keamanan", r"kode\s+masuk", r"kode\s+konfirmasi", r"kod\s+pengesahan",
    r"رمز\s+التحقق", r"رمز\s+الأمان", "الرمز", "كود",
    r"קוד\s+אימות", r"קוד\s+אבטחה", "קוד",
]
_OTP_KW_RE = "(?:" + "|".join(_OTP_KW_LIST) + ")"
_OTP_CTX_RE = re.compile(_OTP_KW_RE, re.I)

_OTP_PATTERNS = [
    # Subject/headline like "168637 - Your temporary login code" or "123456 is your verification code"
    re.compile(
        r"\b([0-9]{4,8})\s*(?:-|–|—|:)?\s*(?:is\s+your\s+|your\s+(?:temporary\s+)?)?"
        r"(?:login|sign-?in|single-?use|verification|security|otp|confirmation|2fa|auth(?:entication)?)"
        r"(?:\s+\w+){0,2}\s*code\b",
        re.I,
    ),
    re.compile(
        r"\b([0-9]{4,8})\s+(?:是您的|是你的|est\s+votre|ist\s+Ihr|es\s+tu|è\s+il\s+tuo|je\s+váš|az\s+Ön)\s*"
        + _OTP_KW_RE,
        re.I,
    ),
    # Multilingual keyword followed by code
    re.compile(
        _OTP_KW_RE
        + r"(?:\s*(?:của\s+bạn|ของคุณ|الخاص\s+بك|untuk\s+anda|dành\s+cho\s+bạn))?"
        + r"\s*(?:is|est|ist|es|è|é|je|van|to|är|er|on|là|adalah|คือ|هو|为|是|為|:|：|=|\s)*"
        r"[【\[(\"「『«‹'\s]*([0-9]{4,8}|(?=[A-Z0-9]*[0-9])[A-Z0-9]{6,8})\b",
        re.I,
    ),
]


def extract_otp(subject, text):
    """Extract a 4-8 digit/alphanumeric OTP code when the email looks like a verification message."""
    clean_txt = re.sub(r"[\u200b-\u200f\ufeff\xa0]+", " ", text or "")
    hay = f"{subject}\n{clean_txt[:3000]}"
    for pat in _OTP_PATTERNS:
        m = pat.search(hay)
        if m:
            return m.group(1)
    if _OTP_CTX_RE.search(hay):
        for m in re.finditer(r"(?m)^\s*([0-9]{4,8})\s*$", hay):
            code = m.group(1)
            if not (len(code) == 4 and 1990 <= int(code) <= 2035):
                return code
    return ""


TG_BOT_TOKEN = CFG.get("tg_bot_token", "")
TG_CHAT_ID = str(CFG.get("tg_chat_id", ""))
_tg_lock = threading.Lock()
_tg_pool = None


def _send_tg_sync(text):
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
    payload = json.dumps({
        "chat_id": TG_CHAT_ID,
        "text": text,
        "disable_web_page_preview": True,
    }).encode()
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
    except Exception:
        pass


def notify_new_mail(acct, sender, subject, folder, body, is_html):
    global _tg_pool
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        return
    plain = html_to_text(body) if (is_html or "<" in (body or "")[:200]) else (body or "")
    otp = extract_otp(subject, plain)
    snippet = plain.replace("\n", " ").strip()[:150]
    lines = [
        "📩 新邮件提醒",
        f"邮箱：{acct['name']}",
        f"发件人：{sender}",
        f"主题：{subject}",
    ]
    if folder and folder.lower() not in ("inbox", "收件箱"):
        lines.append(f"文件夹：{folder}")
    if otp:
        lines.append(f"🔑 验证码：{otp}")
    if snippet:
        lines.append(f"摘要：{snippet}")
    msg = "\n".join(lines)
    with _tg_lock:
        if _tg_pool is None:
            from concurrent.futures import ThreadPoolExecutor
            _tg_pool = ThreadPoolExecutor(max_workers=2)
        _tg_pool.submit(_send_tg_sync, msg)


def translate_text(text, target="zh-CN"):
    """Free Google Translate endpoint, chunked. Returns translated text."""
    chunks, buf = [], ""
    for line in text.split("\n"):
        if len(buf) + len(line) > 450:
            chunks.append(buf)
            buf = line
        else:
            buf = buf + "\n" + line if buf else line
    if buf:
        chunks.append(buf)
    out = []
    for chunk in chunks[:20]:
        if not chunk.strip():
            out.append(chunk)
            continue
        try:
            url = ("https://translate.googleapis.com/translate_a/single"
                   "?client=gtx&sl=auto&tl=" + target + "&dt=t&q="
                   + urllib.parse.quote(chunk))
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            out.append("".join(seg[0] for seg in data[0] if seg and seg[0]))
        except Exception:
            # Fallback: MyMemory free API (en -> zh-CN).
            url = ("https://api.mymemory.translated.net/get?langpair=en|zh-CN&q="
                   + urllib.parse.quote(chunk))
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            out.append(data["responseData"]["translatedText"])
        time.sleep(0.3)
    return "\n".join(out)



def oauth_poll(pid):
    """后台轮询微软授权结果并保存账号，不依赖等待页一直开着。

    旧版只在浏览器刷新 /oauth/check 时才向微软换 token，用户切到别的
    页面/点了侧边栏表单，授权结果就没人取，账号永远加不上。
    """
    pend = oauth_pending.get(pid)
    if not pend:
        return
    interval = max(5, int(pend.get("interval", 5)))
    while time.time() < pend["expires"]:
        time.sleep(interval)
        try:
            tok = ms_post("/token", {
                "client_id": pend["client_id"],
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "device_code": pend["device_code"]})
        except Exception:
            continue  # 网络抖动，下轮再试
        err = tok.get("error")
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
            continue
        if "refresh_token" not in tok:
            pend["status"] = "error"
            pend["message"] = "授权失败：" + str(
                tok.get("error_description", tok))[:300]
            return
        try:
            graph_req(tok["access_token"], "/me/messages?$top=1&$select=id")
        except Exception as e:
            pend["status"] = "error"
            pend["message"] = (f"授权成功但读取邮箱失败，未保存：{e}"
                               "请确认微软页面登录的就是这个邮箱。")
            return
        conn = db()
        existing = conn.execute(
            "SELECT name FROM accounts WHERE user=? AND auth='oauth'",
            (pend["user"],)).fetchone()
        if existing:  # 重新授权：更新已有账号，不建重复账号
            name = existing[0]
            conn.execute(
                "UPDATE accounts SET label=?, password=?, client_id=? WHERE name=?",
                (pend["label"], encrypt_secret(tok["refresh_token"]),
                 pend["client_id"], name))
        else:
            name, suffix = pend["label"], 2
            while conn.execute("SELECT 1 FROM accounts WHERE name=?",
                               (name,)).fetchone():
                name = f"{pend['label']}{suffix}"
                suffix += 1
            conn.execute(
                "INSERT INTO accounts(name,label,host,user,password,auth,client_id)"
                " VALUES(?,?,?,?,?,'oauth',?)",
                (name, pend["label"], "outlook.office365.com", pend["user"],
                 encrypt_secret(tok["refresh_token"]), pend["client_id"]))
        conn.commit()
        conn.close()
        _graph_unsupported.discard(name)
        with _token_lock:
            for k in [k for k in _token_cache if k[0] == name]:
                _token_cache.pop(k, None)
        pend["name"] = name
        pend["status"] = "done"
        threading.Thread(target=fetch_all, daemon=True).start()
        return
    pend["status"] = "error"
    pend["message"] = "授权已过期，请重新添加 Outlook。"


def poll_loop():
    while True:
        fetch_all()
        time.sleep(POLL_SECONDS)


PAGE = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Crect width='100' height='100' rx='20' fill='%231a73e8'/%3E%3Cpath d='M18 30h64v40H18z' fill='white'/%3E%3Cpath d='M18 32l32 24 32-24' fill='none' stroke='%231a73e8' stroke-width='6'/%3E%3C/svg%3E">
<title>邮件</title>
<style>
*{{box-sizing:border-box}}
body{{font-family:"Google Sans",system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
margin:0;background:#f6f8fc;color:#202124}}
header{{background:#f6f8fc;padding:10px 16px;display:flex;gap:14px;align-items:center;
position:sticky;top:0;z-index:10}}
.logo{{font-size:21px;color:#444746;display:flex;align-items:center;gap:9px;white-space:nowrap}}
.logo .env{{width:34px;height:26px;border-radius:5px;background:linear-gradient(135deg,#ea4335 0 33%,#fbbc04 33% 66%,#34a853 66%);
display:inline-flex;align-items:center;justify-content:center;color:#fff;font-size:16px}}
.search{{flex:1;max-width:640px;background:#e9eef6;border-radius:24px;padding:11px 18px;
color:#5f6368;font-size:14px;display:flex;gap:10px;align-items:center}}
.status{{color:#5f6368;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:42%;flex:none}}
button{{background:#0b57d0;color:#fff;border:0;border-radius:20px;padding:9px 18px;
font-size:14px;cursor:pointer;white-space:nowrap}}
button:hover{{box-shadow:0 1px 4px rgba(0,0,0,.25)}}
.layout{{display:flex;max-width:1440px;margin:0 auto;align-items:flex-start;padding:0 8px}}
aside{{width:320px;flex:none;padding:6px 14px 12px 6px;position:sticky;top:62px;max-height:calc(100vh - 70px);overflow-y:auto}}
aside .box{{padding:4px 0}}
aside a{{display:flex;justify-content:space-between;align-items:center;
padding:7px 12px 7px 20px;border-radius:0 20px 20px 0;color:#202124;font-size:14px;
text-decoration:none;margin-right:8px}}
aside a:hover{{background:#e9eef6}}
aside a.on{{background:#d3e3fd;font-weight:600;color:#041e49}}
aside .cnt{{color:#5f6368;font-size:12px}}
aside .acct{{display:flex;align-items:center}}
aside .ops{{display:none;align-items:center;flex:none}}
aside .acct.show-ops .ops,aside .acct:hover .ops{{display:flex}}
aside .acct a{{flex:1;min-width:0;margin-right:0}}
aside .acct a span:first-child{{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
main{{flex:1;min-width:0;background:#fff;border-radius:16px;margin-bottom:16px;
box-shadow:0 1px 2px rgba(60,64,67,.12);overflow:hidden}}
.toolbar{{display:flex;gap:10px;align-items:center;padding:10px 16px;
border-bottom:1px solid #e0e3e7;color:#5f6368;font-size:13px}}
.row{{display:flex;align-items:center;gap:12px;padding:10px 16px;cursor:pointer;
border-bottom:1px solid #f0f2f5;font-size:14px}}
.row:hover{{box-shadow:inset 0 -1px 0 #dadce0,0 1px 3px rgba(60,64,67,.18);position:relative;z-index:1}}
.row.read{{background:#f2f6fc;color:#5f6368}}
.avatar{{width:34px;height:34px;border-radius:50%;flex:none;color:#fff;font-weight:600;
display:flex;align-items:center;justify-content:center;font-size:15px}}
.from{{width:190px;flex:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.row.unread .from,.row.unread .subj{{font-weight:700;color:#202124}}
.mid{{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
.snippet{{color:#5f6368;font-weight:400}}
.tag{{background:#e8f0fe;color:#0b57d0;border-radius:4px;padding:1px 6px;font-size:11px;
margin-right:6px;vertical-align:1px}}
.date{{flex:none;color:#5f6368;font-size:12px;width:86px;text-align:right}}
.row.unread .date{{font-weight:700;color:#202124}}
.detail{{padding:20px 28px 32px}}
.detail h2{{font-size:21px;font-weight:400;margin:6px 0 16px}}
.detail .meta{{color:#5f6368;font-size:13px;display:flex;gap:10px;align-items:center;
margin-bottom:18px}}
#body{{white-space:pre-wrap;word-break:break-word;line-height:1.65;font-size:14.5px}}
#body img{{max-width:100%}}
.backbar{{display:flex;gap:10px;align-items:center;padding:10px 16px;
border-bottom:1px solid #e0e3e7}}
.backbar a{{color:#444746;text-decoration:none;font-size:20px;padding:2px 8px;border-radius:50%}}
.backbar a:hover{{background:#e9eef6}}
aside .acct.dragging{{background:#d3e3fd;border-radius:10px;opacity:.92;
box-shadow:0 4px 14px rgba(0,0,0,.22);position:relative;z-index:5}}
aside .acct{{touch-action:pan-y}}
aside .acct a{{-webkit-user-drag:none;user-select:none}}
body.dragging-acct{{user-select:none;cursor:grabbing}}
body.dragging-acct aside .acct{{touch-action:none}}
aside .seq{{color:#5f6368;font-size:12px;min-width:18px;text-align:right;flex:none}}
aside .handle{{cursor:grab;color:#9aa0a6;padding:4px 2px 4px 6px;flex:none;
touch-action:none;user-select:none;-webkit-user-drag:none;font-size:14px}}
aside .handle:active{{cursor:grabbing}}
.acctsearch{{width:100%;padding:9px 12px;margin-bottom:10px;border:1px solid #dadce0;
border-radius:20px;font-size:13.5px;background:#fff;outline:none}}
.acctsearch:focus{{border-color:#0b57d0}}
.addbox{{margin-top:14px;background:#fff;border-radius:14px;padding:12px 14px;
box-shadow:0 1px 2px rgba(60,64,67,.12)}}
.addbox b{{font-size:14px}}
.addbox input{{width:100%;padding:8px 10px;margin:5px 0;border:1px solid #dadce0;
border-radius:8px;font-size:13.5px}}
.addbox button{{width:100%;margin-top:5px}}
.empty{{padding:48px;text-align:center;color:#5f6368}}
@media(max-width:700px){{aside{{display:none}}.search{{display:none}}
.from{{width:110px}}.date{{width:64px}}.detail{{padding:16px}}}}

.burger{{display:none;background:none;color:#444746;font-size:20px;padding:0 4px;box-shadow:none}}
.search input{{flex:1;border:0;background:none;outline:none;font-size:15px;min-width:110px}}
.rmain{{flex:1;min-width:0}}
.r1{{display:flex;align-items:baseline;gap:8px}}
.r1 .from{{flex:1;width:auto}}
.r2{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:1px 0}}
.r3{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#5f6368;font-size:13.5px}}
.dot{{width:9px;height:9px;border-radius:50%;background:#0b57d0;flex:none;align-self:center}}
.star{{background:none;color:#9aa0a6;font-size:19px;padding:2px 4px;box-shadow:none;align-self:flex-end}}
.star.on{{color:#f9ab00}}
.otpbtn{{background:#c2e7ff;color:#001d35;border-radius:16px;padding:5px 14px;font-size:13px;font-weight:500;margin-top:6px;display:inline-flex;align-items:center;gap:4px}}
.otpbtn:hover{{background:#a8d8f8;box-shadow:0 1px 2px rgba(0,0,0,.15)}}
.otpbtn.copied{{background:#c4eed0;color:#072711}}
.copybtn{{background:#e9eef6;color:#0b57d0;border-radius:14px;padding:4px 10px;font-size:12px;font-weight:500}}
.copybtn:hover{{background:#d3e3fd;box-shadow:none}}
.copybtn.copied{{background:#c4eed0;color:#072711}}
.tgbtn{{background:#e9eef6;color:#444746;border-radius:14px;padding:4px 10px;font-size:12px;font-weight:500}}
.tgbtn.on{{background:#c4eed0;color:#072711}}
.tgbtn:hover{{box-shadow:none;opacity:.9}}
.overlay{{display:none}}
@media(max-width:700px){{
 header{{padding:10px 12px}}
 .logo{{display:none}}
 .search{{display:flex;max-width:none;background:#fff;border-radius:28px;
  padding:10px 16px;box-shadow:0 1px 4px rgba(60,64,67,.18)}}
 .search .status{{display:none}}
 .burger{{display:block}}
 header>button{{padding:9px 13px;font-size:13px}}
 .layout{{padding:0 10px}}
 aside{{display:block;position:fixed;left:0;top:0;bottom:0;width:min(86vw,360px);z-index:50;
  background:#f6f8fc;padding:18px 14px;overflow-y:auto;
  transform:translateX(-105%);transition:transform .22s;box-shadow:2px 0 12px rgba(0,0,0,.18)}}
 body.drawer aside{{transform:none}}
 body.drawer .overlay{{display:block;position:fixed;inset:0;background:rgba(0,0,0,.35);z-index:40}}
 main{{background:none;box-shadow:none;border-radius:0;overflow:visible}}
 .toolbar{{border:0;padding:8px 6px;font-size:16px;color:#444746}}
 .row{{background:#fff;border-radius:14px;margin-bottom:8px;border-bottom:0;
  padding:13px 14px;align-items:flex-start;box-shadow:0 1px 2px rgba(60,64,67,.10)}}
 .row.read{{background:#fff}}
 .avatar{{width:42px;height:42px;font-size:18px}}
 .from{{font-size:16px}}
 .r2{{font-size:15px}}
 .date{{width:auto;font-size:13px}}
 .detail{{background:#fff;border-radius:14px}}
 .backbar{{background:#fff;border-radius:14px 14px 0 0}}
}}
</style></head><body>
<header><div class="logo"><span class="env">✉</span>邮件</div>
<form class="search" method="get" action="/">
<button type="button" class="burger" onclick="document.body.classList.toggle('drawer')">☰</button>
<input name="q" placeholder="搜索邮件" value="{q}">
<span id="status" class="status">{status}</span></form>
<button onclick="location.href='/compose?account='+encodeURIComponent('{cur_account}')">✎ 写邮件</button><button onclick="fetchNow(this,'{cur_account}')">⟳ 立即收取</button><button onclick="fetchNow(this,'')">全部收取</button></header>
<div class="overlay" onclick="document.body.classList.remove('drawer')"></div>
<div class="layout"><aside>{sidebar}</aside><main>{content}</main></div>
<script>
async function fetchNow(btn,acct){{btn.disabled=true;btn.textContent='收取中…';
 const r=await fetch('/fetch'+(acct?'?account='+encodeURIComponent(acct):''),{{method:'POST'}});const t=await r.text();
 document.getElementById('status').textContent=t;location.reload();}}
function filterAccts(v){{v=v.trim().toLowerCase();
 document.querySelectorAll('aside .acct').forEach(function(row){{
  row.style.display=(!v||row.dataset.search.includes(v))?'':'none';}});}}
function toggleAll(cb){{document.querySelectorAll('.sel').forEach(function(x){{x.checked=cb.checked;}});}}
async function deleteSel(){{const ids=[...document.querySelectorAll('.sel:checked')].map(x=>x.value);
 if(!ids.length){{alert('先勾选要删除的邮件');return;}}
 if(!confirm('删除选中的 '+ids.length+' 封邮件？'))return;
 const body=new URLSearchParams({{ids:ids.join(',')}});
 await fetch('/delete',{{method:'POST',body:body}});location.reload();}}
async function starNow(btn,id){{const r=await fetch('/star?id='+id,{{method:'POST'}});
 const t=await r.text();btn.textContent=t==='1'?'★':'☆';btn.classList.toggle('on',t==='1');}}
async function toggleTg(btn,name){{
 btn.disabled=true;
 const r=await fetch('/tg_toggle',{{method:'POST',body:new URLSearchParams({{name:name}})}});
 const t=await r.text();btn.disabled=false;
 const on=(t==='1');
 if(btn.classList.contains('tgbtn')){{
  btn.classList.toggle('on',on);
  btn.textContent=on?'🔔 TG提醒:开':'🔕 TG提醒:关';
 }}else{{
  btn.textContent=on?'🔔':'🔕';
  btn.title=on?'点击关闭 TG 新邮件提醒':'点击开启 TG 新邮件提醒';
 }}
}}
function copyText(btn,text,orig){{
 const done=()=>{{btn.classList.add('copied');btn.textContent='✓ 已复制';
  clearTimeout(btn._t);btn._t=setTimeout(()=>{{btn.classList.remove('copied');btn.textContent=orig;}},1500);}};
 if(navigator.clipboard&&window.isSecureContext){{
  navigator.clipboard.writeText(text).then(done).catch(()=>fallbackCopy(text,done));
 }}else{{fallbackCopy(text,done);}}
}}
function fallbackCopy(text,cb){{
 const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
 document.body.appendChild(ta);ta.select();try{{document.execCommand('copy');}}catch(e){{}}
 document.body.removeChild(ta);if(cb)cb();
}}
async function saveOrder(box){{
 const names=[...box.querySelectorAll('.acct')].map(function(x){{return x.dataset.name;}});
 const body=new URLSearchParams({{names:names.join(',')}});
 await fetch('/accounts/reorder',{{method:'POST',body:body}});
}}
// 拖动排序，照 tanZ 面板写法：整行 draggable，按住拖，松手保存
let draggedRow=null;
document.querySelectorAll('aside .acct').forEach(function(row){{
 row.addEventListener('dragstart',function(e){{draggedRow=this;
  e.dataTransfer.effectAllowed='move';
  try{{e.dataTransfer.setData('text/plain',row.dataset.name);}}catch(err){{}}
  setTimeout(function(){{row.classList.add('dragging');}},0);}});
 row.addEventListener('dragend',function(){{this.classList.remove('dragging');
  saveOrder(this.parentElement);}});
 row.addEventListener('dragover',function(e){{e.preventDefault();
  if(!draggedRow||draggedRow===this)return;
  const bounding=this.getBoundingClientRect();
  const offset=e.clientY-bounding.top;
  if(offset>bounding.height/2)this.parentNode.insertBefore(draggedRow,this.nextSibling);
  else this.parentNode.insertBefore(draggedRow,this);
  document.querySelectorAll('aside .acct .seq').forEach(function(el,i){{el.textContent=i+1;}});}});
}});
async function renameAcct(name,label){{const v=prompt('邮箱名称',label);
 if(!v||v.trim()===label)return;
 const body=new URLSearchParams({{name:name,label:v.trim()}});
 await fetch('/accounts/rename',{{method:'POST',body:body}});location.reload();}}
document.querySelectorAll('aside .acct').forEach(function(row){{
 const link=row.querySelector('a');let timer=null;
 link.addEventListener('click',function(e){{e.preventDefault();
  clearTimeout(timer);timer=setTimeout(function(){{location.href=link.href;}},260);}});
 row.addEventListener('dblclick',function(e){{e.preventDefault();clearTimeout(timer);
  row.classList.toggle('show-ops');}});}});
document.querySelectorAll('details.addbox').forEach(function(d,i){{
 if(sessionStorage.getItem('addbox'+i)==='1')d.open=true;
 d.addEventListener('toggle',function(){{
  sessionStorage.setItem('addbox'+i,d.open?'1':'0');}});
 d.querySelectorAll('input').forEach(function(inp,j){{
  const k='addbox'+i+'-'+j,v=sessionStorage.getItem(k);
  if(v&&!inp.value)inp.value=v;
  inp.addEventListener('input',function(){{sessionStorage.setItem(k,inp.value);}});}});}});
let translated=false;
async function translateNow(btn,id){{const box=document.getElementById('body');
 if(translated){{box.innerHTML=box.dataset.orig;translated=false;btn.textContent='🌐 翻译成中文';return;}}
 btn.disabled=true;btn.textContent='翻译中…';
 try{{const r=await fetch('/translate?id='+id,{{method:'POST'}});const t=await r.text();
  if(!box.dataset.orig)box.dataset.orig=box.innerHTML;
  box.textContent=t;translated=true;btn.textContent='显示原文';}}
 catch(e){{btn.textContent='翻译失败，重试';}}
 btn.disabled=false;}}
</script></body></html>"""


_login_lock = threading.Lock()
_login_fails = {}  # ip -> [fail_count, locked_until]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def authed(self):
        cookie = self.headers.get("Cookie", "")
        token = hashlib.sha256(WEB_PASSWORD.encode()).hexdigest()
        return f"auth={token}" in cookie

    def sidebar_html(self, current=""):
        conn = db()
        counts = dict(conn.execute(
            "SELECT account, COUNT(*) FROM mails GROUP BY account").fetchall())
        conn.close()
        total = sum(counts.values())
        items = [(f'<a href="/" class="{"on" if not current else ""}">'
                  f'<span>全部邮箱</span><span class="cnt">{total}</span></a>')]
        for seq, acct in enumerate(load_accounts(), 1):
            name = acct["name"]
            label = acct.get("label", name)
            on = "on" if current == name else ""
            tg_on = acct.get("tg_notify", False)
            tg_icon = "🔔" if tg_on else "🔕"
            tg_title = "点击关闭 TG 新邮件提醒" if tg_on else "点击开启 TG 新邮件提醒"
            items.append(
                f'<div class="acct" draggable="true" data-name="{html.escape(name, quote=True)}" data-search="{html.escape((label + " " + acct["user"]).lower(), quote=True)}">'
                f'<span class="seq">{seq}</span>'
                '<span class="handle" title="按住拖拽排序">☰</span>'
                f'<a href="/?account={urllib.parse.quote(name)}" class="{on}" style="flex:1">'
                f'<span>✉ {html.escape(label)}</span>'
                f'<span class="cnt">{counts.get(name, 0)}</span></a>'
                '<span class="ops">'
                f'<button type="button" title="{tg_title}" style="background:none;color:#5f6368;'
                f'padding:4px 2px;font-size:13px;box-shadow:none" '
                f'onclick="toggleTg(this,{html.escape(json.dumps(name), quote=True)})">{tg_icon}</button>'
                f'<button title="改名" style="background:none;color:#5f6368;'
                f'padding:4px 2px;font-size:14px;box-shadow:none" '
                f'onclick="renameAcct(\'{html.escape(name, quote=True)}\','
                f'\'{html.escape(label, quote=True)}\')">✎</button>'
                f'<form method="post" action="/accounts/delete" '
                f'onsubmit="return confirm(\'删除邮箱 {html.escape(label)}？已收邮件保留\')">'
                f'<input type="hidden" name="name" value="{html.escape(name)}">'
                f'<button type="submit" title="删除" style="background:none;color:#c00;'
                f'padding:4px 6px;font-size:15px">×</button></form></span></div>')
        form = (
            '<details class="addbox" style="margin-top:46vh">''<summary style="cursor:pointer;font-weight:600;font-size:14px">＋ 添加邮箱</summary>'
            '<form method="post" action="/accounts/add">'
            '<input name="label" placeholder="名称（如 Yahoo）" required>'
            '<input name="user" placeholder="邮箱地址" required>'
            '<input name="password" type="password" placeholder="应用密码" required>'
            '<input name="host" placeholder="IMAP 服务器（可空，自动识别）">'
            '<button type="submit">添加并收取</button>'
            '</form></details>'
            '<details class="addbox">'
            '<summary style="cursor:pointer;font-weight:600;font-size:14px">'
            '＋ 添加 Outlook（OAuth）</summary>'
            '<form method="post" action="/accounts/add_outlook">'
            '<input name="label" placeholder="名称（如 Outlook）" required>'
            '<input name="user" placeholder="Outlook/Hotmail 邮箱地址" required>'
            '<input name="client_id" placeholder="微软应用 client_id" required>'
            '<button type="submit">开始微软授权</button>'
            '</form></details>')
        search = ('<input class="acctsearch" placeholder="搜索邮箱" '
                  'oninput="filterAccts(this.value)">')
        return search + '<div class="box">' + "".join(items) + "</div>" + form

    def send_html(self, content, status_line="", sidebar="", q="", cur_account=""):
        body = PAGE.format(status=html.escape(status_line), content=content,
                           sidebar=sidebar, q=html.escape(q, quote=True),
                           cur_account=html.escape(cur_account, quote=True)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gzip.compress(body, 6)
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/login":
            self.send_html(
                '<form method="post" action="/login" style="text-align:center;margin-top:80px">'
                '<input type="password" name="password" placeholder="访问密码" '
                'style="padding:10px;font-size:16px;border:1px solid #ccc;border-radius:8px"> '
                '<button type="submit">进入</button></form>')
            return
        if not self.authed():
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
            return
        status_line = f"上次收取 {last_fetch['time'] or '-'}：{last_fetch['result']}（每 {POLL_SECONDS} 秒自动收取）"
        if parsed.path == "/oauth/check":
            pid = parse_qs(parsed.query).get("id", [""])[0]
            pend = oauth_pending.get(pid)
            if not pend:
                self.send_html('<p>授权已过期，请重新添加 Outlook。'
                               '<a href="/">返回</a></p>', "", "")
                return
            if pend.get("status") == "done":
                name = pend.get("name", "")
                oauth_pending.pop(pid, None)
                self.send_response(302)
                self.send_header("Location", "/?account=" + urllib.parse.quote(name))
                self.end_headers()
                return
            if pend.get("status") in ("error", "saved_imap_off"):
                msg = pend.get("message", "授权失败")
                oauth_pending.pop(pid, None)
                self.send_html('<p>' + html.escape(msg)
                               + '<br><a href="/">返回</a></p>', "", "")
                return
            self.send_html(
                '<meta http-equiv="refresh" content="5">'
                '<p>等待微软授权中…请在微软页面输入代码 '
                f'<b style="font-size:22px">{html.escape(pend["user_code"])}</b>'
                f' 并登录 {html.escape(pend["user"])}，完成后本页自动跳转。</p>'
                '<p>服务器在后台等授权结果，这个页面关掉也没关系，'
                '授权成功后刷新首页左侧就会出现该邮箱。</p>',
                "", "")
            return
        if parsed.path == "/compose":
            cur = parse_qs(parsed.query).get("account", [""])[0]
            opts = "".join(
                f'<option value="{html.escape(a["name"], quote=True)}"'
                f'{" selected" if a["name"] == cur or a["user"] == cur else ""}>'
                f'{html.escape(a["user"])}</option>'
                for a in load_accounts())
            self.send_html(
                '<div class="detail" style="padding:18px">'
                '<h2>写邮件</h2>'
                '<form method="post" action="/send">'
                f'<p>发件邮箱<br><select name="account" style="width:100%;padding:10px;'
                f'font-size:15px;border:1px solid #ccc;border-radius:8px">{opts}</select></p>'
                '<p>收件人<br><input name="to" required placeholder="对方邮箱，多个用逗号分隔" '
                'style="width:100%;padding:10px;font-size:15px;border:1px solid #ccc;'
                'border-radius:8px;box-sizing:border-box"></p>'
                '<p>主题<br><input name="subject" required '
                'style="width:100%;padding:10px;font-size:15px;border:1px solid #ccc;'
                'border-radius:8px;box-sizing:border-box"></p>'
                '<p>正文<br><textarea name="body" rows="12" required '
                'style="width:100%;padding:10px;font-size:15px;border:1px solid #ccc;'
                'border-radius:8px;box-sizing:border-box"></textarea></p>'
                '<button type="submit">发送</button> '
                '<a href="/">取消</a></form></div>',
                status_line, self.sidebar_html(cur))
            return
        conn = db()
        if parsed.path == "/mail":
            mid = parse_qs(parsed.query).get("id", [""])[0]
            row = conn.execute(
                "SELECT account,sender,subject,date,body,is_html FROM mails WHERE id=?",
                (mid,)).fetchone()
            if row:
                conn.execute("UPDATE mails SET is_read=1 WHERE id=?", (mid,))
                conn.commit()
            conn.close()
            if not row:
                self.send_html('<div class="empty">邮件不存在<br><a href="/">返回</a></div>',
                               status_line, self.sidebar_html())
                return
            account, sender, subject, date, body, is_html = row
            if is_html:
                # 邮件里的链接在新标签页打开，避免验证页被关在 iframe 里
                # （sandbox 禁脚本，Oracle 等注册页会报需要 JavaScript）
                inject = ('<base target="_blank"><style>'
                          'html,body{margin:0;padding:0;max-width:100%}'
                          'img{max-width:100%!important;height:auto!important}'
                          'table{max-width:100%!important}'
                          'td,th{word-break:break-word}'
                          'a img{border:0}'
                          'img{font-size:16px;color:#1a73e8}'
                          '</style>')
                framed = re.sub(r'(<head[^>]*>)', r'\1' + inject,
                                body, count=1, flags=re.I)
                if framed == body:
                    framed = inject + body
                def _img_label(m):
                    tag = m.group(0)
                    alt = re.search(r'alt=["\']([^"\']+)["\']', tag, re.I)
                    return tag + ('<span style="display:inline-block;padding:10px 18px;'
                                  'background:#1a73e8;color:#fff;border-radius:6px;'
                                  'font-size:15px">' + html.escape(alt.group(1)) + '</span>'
                                  if alt and alt.group(1).strip() else '')
                framed = re.sub(r'<img[^>]*>', _img_label, framed, flags=re.I)
                body_html = ('<iframe id="mailframe" '
                             'sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox" '
                             'style="width:100%;border:0;min-height:300px" '
                             'srcdoc="' + html.escape(framed, quote=True) + '"></iframe>'
                             '<script>document.getElementById("mailframe").onload=function(){'
                             'try{this.style.height=(this.contentDocument.body.scrollHeight+30)+"px";}'
                             'catch(e){}};</script>')
                # 兜底：把正文里的链接列出来，按钮点不动时也能直接打开
                seen_links, link_items = set(), []
                for m in re.finditer(
                        r'<a[^>]+href=["\'](https?://[^"\']+)["\'][^>]*>(.*?)</a>',
                        body, re.S | re.I):
                    url = html.unescape(m.group(1))
                    if url in seen_links:
                        continue
                    seen_links.add(url)
                    label = re.sub(r'<[^>]+>', '', m.group(2)).strip()
                    label = html.unescape(label) or urllib.parse.urlparse(url).netloc
                    link_items.append(
                        f'<div style="margin:6px 0"><a href="{html.escape(url, quote=True)}" '
                        f'target="_blank" rel="noopener">{html.escape(label[:80])}</a></div>')
                if link_items:
                    body_html += ('<div style="margin-top:16px;padding-top:12px;'
                                  'border-top:1px solid #e0e0e0;font-size:14px">'
                                  '<b>邮件中的链接</b>' + ''.join(link_items) + '</div>')
            else:
                body_html = html.escape(body)
            initial = html.escape((sender.strip()[:1] or "?").upper())
            color = AVATAR_COLORS[sum(sender.encode()) % len(AVATAR_COLORS)]
            self.send_html(
                f'<div class="backbar"><a href="/?account={urllib.parse.quote(account)}" '
                f'title="返回">←</a>'
                f'<button onclick="translateNow(this,{int(mid)})">🌐 翻译成中文</button></div>'
                f'<div class="detail"><h2>{html.escape(subject)} '
                f'<span class="tag">{html.escape(account)}</span></h2>'
                f'<div class="meta"><span class="avatar" style="background:{color}">'
                f'{initial}</span><span><b style="color:#202124">{html.escape(sender)}</b>'
                f'<br>{html.escape(date)}</span></div>'
                f'<div id="body">{body_html}</div></div>', status_line,
                self.sidebar_html(account))
            return
        account_filter = parse_qs(parsed.query).get("account", [""])[0]
        q = parse_qs(parsed.query).get("q", [""])[0].strip()
        sql = ("SELECT id,account,sender,subject,date,substr(body,1,32768),"
               "is_html,is_read,starred,folder FROM mails WHERE 1=1")
        params = []
        if account_filter:
            sql += " AND account=?"
            params.append(account_filter)
        if q:
            sql += " AND (sender LIKE ? OR subject LIKE ? OR body LIKE ?)"
            params += [f"%{q}%"] * 3
        sql += " ORDER BY date DESC, id DESC LIMIT 200"
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        if q:
            ql = q.lower()
            rows = [r for r in rows
                    if ql in r[2].lower() or ql in r[3].lower()
                    or ql in (html_to_text(r[5]) if r[6] else r[5]).lower()]
        if q:
            title = f'搜索「{html.escape(q)}」· {len(rows)} 封'
        elif account_filter:
            acct_js = json.dumps(account_filter)
            cur_acct = next((a for a in load_accounts() if a["name"] == account_filter), None)
            tg_on = bool(cur_acct and cur_acct.get("tg_notify"))
            tg_cls = "tgbtn on" if tg_on else "tgbtn"
            tg_lbl = "🔔 TG提醒:开" if tg_on else "🔕 TG提醒:关"
            title = (f'{html.escape(account_filter)} '
                     f'<button type="button" class="copybtn" '
                     f'onclick="copyText(this,{html.escape(acct_js, quote=True)},\'复制\')" '
                     f'title="复制邮箱">复制</button> '
                     f'<button type="button" class="{tg_cls}" '
                     f'onclick="toggleTg(this,{html.escape(acct_js, quote=True)})" '
                     f'title="开关此邮箱的 TG 新邮件提醒">{tg_lbl}</button> '
                     f'收件箱 · {len(rows)} 封')
        else:
            title = f'所有收件箱 · {len(rows)} 封'
        toolbar = (f'<div class="toolbar"><label style="display:flex;align-items:center;gap:4px">'
                   f'<input type="checkbox" id="selall" onclick="toggleAll(this)">全选</label>'
                   f'<span>{title}</span>'
                   f'<button id="delbtn" onclick="deleteSel()" style="background:#fce8e6;color:#c5221f">🗑 删除选中</button>'
                   f'<span style="margin-left:auto">每 {POLL_SECONDS} 秒自动收取</span></div>')
        if not rows:
            hint = "没有搜到，换个关键词试试。" if q else "还没有邮件，点上面「立即收取」试试。"
            content = toolbar + f'<div class="empty">{hint}</div>'
        else:
            parts = [toolbar]
            for r in rows:
                plain_text = html_to_text(r[5]) if (r[6] or "<" in (r[5] or "")[:200]) else (r[5] or "")
                snippet = plain_text.replace("\n", " ")[:90]
                otp = extract_otp(r[3], plain_text)
                otp_html = ""
                if otp:
                    otp_label = f"复制代码：{otp}"
                    otp_js = json.dumps(otp)
                    otp_lbl_js = json.dumps(otp_label)
                    otp_html = (f'<div><button type="button" class="otpbtn" '
                                f'onclick="event.stopPropagation();copyText(this,{html.escape(otp_js, quote=True)},{html.escape(otp_lbl_js, quote=True)})">'
                                f'{html.escape(otp_label)}</button></div>')
                sender_name = re.sub(r"\s*<[^>]*>", "", r[2]).strip().strip('"') or r[2]
                initial = html.escape((sender_name[:1] or "?").upper())
                color = AVATAR_COLORS[sum(r[2].encode()) % len(AVATAR_COLORS)]
                cls = "read" if r[7] else "unread"
                dot = "" if r[7] else '<span class="dot"></span>'
                star_cls = "star on" if r[8] else "star"
                star_ch = "★" if r[8] else "☆"
                folder_tag = (f'<span class="tag">{html.escape(r[9])}</span>'
                              if r[9] and r[9] != "INBOX" else "")
                parts.append(
                    f'<div class="row {cls}" onclick="location.href=\'/mail?id={r[0]}\'">'
                    f'<input type="checkbox" class="sel" value="{r[0]}" onclick="event.stopPropagation()" style="width:18px;height:18px;flex:none;align-self:center">'
                    f'<span class="avatar" style="background:{color}">{initial}</span>'
                    f'<div class="rmain"><div class="r1">'
                    f'<span class="from">{html.escape(sender_name)}</span>'
                    f'<span class="date">{html.escape(r[4][5:] if len(r[4]) > 10 else r[4])}</span>'
                    f'{dot}</div>'
                    f'<div class="r2"><span class="tag">{html.escape(r[1])}</span>'
                    f'{folder_tag}'
                    f'<span class="subj">{html.escape(r[3])}</span></div>'
                    f'<div class="r3">{html.escape(snippet)}</div>'
                    f'{otp_html}</div>'
                    f'<button class="{star_cls}" onclick="event.stopPropagation();'
                    f'starNow(this,{r[0]})">{star_ch}</button>'
                    f'</div>')
            content = "".join(parts)
        self.send_html(content, status_line, self.sidebar_html(account_filter), q, account_filter)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length).decode(errors="replace")
        if self.path == "/login":
            ip = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or self.client_address[0]
            now = time.time()
            with _login_lock:
                rec = _login_fails.get(ip)
                if rec and now < rec[1]:
                    wait_s = int(rec[1] - now) + 1
                    msg = (f'<p style="text-align:center;margin-top:80px">'
                           f'登录失败次数过多，请 {wait_s} 秒后再试 '
                           f'<a href="/login">返回</a></p>')
                    body = PAGE.format(status="", content=msg, sidebar="", q="", cur_account="").encode()
                    self.send_response(429)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Retry-After", str(wait_s))
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

            password = parse_qs(data).get("password", [""])[0]
            if hmac.compare_digest(password.encode("utf-8"), WEB_PASSWORD.encode("utf-8")):
                with _login_lock:
                    _login_fails.pop(ip, None)
                token = hashlib.sha256(WEB_PASSWORD.encode()).hexdigest()
                is_https = self.headers.get("X-Forwarded-Proto", "").lower() == "https"
                sec = "; Secure" if is_https else ""
                self.send_response(302)
                self.send_header("Set-Cookie", f"auth={token}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax{sec}")
                self.send_header("Location", "/")
                self.end_headers()
            else:
                with _login_lock:
                    cnt, _ = _login_fails.get(ip, [0, 0])
                    cnt += 1
                    locked_until = now + 300 if cnt >= 5 else 0
                    _login_fails[ip] = [0 if locked_until else cnt, locked_until]
                hint = "，已锁定 5 分钟" if locked_until else f"（还可尝试 {5 - cnt} 次）"
                self.send_html(f'<p style="text-align:center;margin-top:80px">密码不对{hint} '
                               '<a href="/login">重试</a></p>')
            return
        if self.path == "/send":
            if not self.authed():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            form = parse_qs(data)
            name = form.get("account", [""])[0]
            to = form.get("to", [""])[0].strip()
            subject = form.get("subject", [""])[0].strip()
            body = form.get("body", [""])[0]
            acct = next((a for a in load_accounts() if a["name"] == name), None)
            if not (acct and to and subject):
                self.send_html('<p>信息不全。<a href="/compose">返回</a></p>',
                               "", self.sidebar_html())
                return
            try:
                send_mail(acct, to, subject, body)
            except Exception as e:
                self.send_html(
                    f'<p>发送失败：{html.escape(str(e))[:400]}<br>'
                    '<a href="/compose">返回重试</a></p>',
                    "", self.sidebar_html(name))
                return
            self.send_html(
                f'<p>已从 {html.escape(acct["user"])} 发送到 {html.escape(to)}。'
                '<a href="/">返回收件箱</a></p>', "", self.sidebar_html(name))
            return
        if self.path == "/accounts/add_outlook":
            if not self.authed():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            form = parse_qs(data)
            label = form.get("label", [""])[0].strip()
            user = form.get("user", [""])[0].strip()
            client_id = form.get("client_id", [""])[0].strip()
            if not (label and user and client_id):
                self.send_html('<p>信息不全。<a href="/">返回</a></p>',
                               "", self.sidebar_html())
                return
            dc = ms_post("/devicecode", {"client_id": client_id,
                                         "scope": MS_SCOPE})
            if "device_code" not in dc:
                self.send_html(
                    '<p>向微软申请授权码失败：' + html.escape(
                        str(dc.get("error_description", dc)))[:300]
                    + '<br>检查 client_id 是否正确、应用是否开启了'
                    '「允许公共客户端流」。<a href="/">返回</a></p>',
                    "", self.sidebar_html())
                return
            pid = os.urandom(16).hex()
            oauth_pending[pid] = {
                "label": label, "user": user, "client_id": client_id,
                "device_code": dc["device_code"], "user_code": dc["user_code"],
                "interval": int(dc.get("interval", 5)),
                "status": "waiting",
                "expires": time.time() + int(dc.get("expires_in", 900))}
            threading.Thread(target=oauth_poll, args=(pid,),
                             daemon=True).start()
            verify_url = dc.get("verification_uri",
                                "https://www.microsoft.com/link")
            # 本页不自动刷新/跳转，免得还没点微软链接页面就变了；
            # 服务器后台轮询授权结果，授权完点下面链接查看即可。
            self.send_html(
                '<p>打开微软授权页，输入代码并登录 '
                f'{html.escape(user)}：</p>'
                f'<p><a href="{html.escape(verify_url, quote=True)}" '
                f'target="_blank" rel="noopener" '
                f'style="font-size:18px">{html.escape(verify_url)}</a></p>'
                f'<p style="font-size:28px;letter-spacing:2px">'
                f'<b>{html.escape(dc["user_code"])}</b></p>'
                '<p>代码有效期约 15 分钟，本页不会自动跳转。'
                '在微软页面点「接受」后，再点下面这个链接：</p>'
                f'<p><a href="/oauth/check?id={pid}">已完成授权，查看结果</a></p>'
                '<p>服务器在后台等结果，关掉本页也没关系，'
                '授权成功后刷新首页左侧就会出现该邮箱。</p>',
                "", "")
            return
        if self.path in ("/accounts/add", "/accounts/delete", "/accounts/rename", "/accounts/reorder"):
            if not self.authed():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            form = parse_qs(data)
            conn = db()
            if self.path == "/accounts/rename":
                new_label = form.get("label", [""])[0].strip()
                if new_label:
                    conn.execute("UPDATE accounts SET label=? WHERE name=?",
                                 (new_label, form.get("name", [""])[0]))
                    conn.commit()
                conn.close()
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            if self.path == "/accounts/reorder":
                names = [n for n in form.get("names", [""])[0].split(",") if n]
                existing = {r[0] for r in conn.execute(
                    "SELECT name FROM accounts").fetchall()}
                if set(names) == existing and len(names) == len(existing):
                    for pos, n in enumerate(names):
                        conn.execute(
                            "UPDATE accounts SET sort=? WHERE name=?",
                            (pos, n))
                    conn.commit()
                conn.close()
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            if self.path == "/accounts/delete":
                conn.execute("DELETE FROM accounts WHERE name=?",
                             (form.get("name", [""])[0],))
                conn.commit()
                conn.close()
                self.send_response(302)
                self.send_header("Location", "/")
                self.end_headers()
                return
            label = form.get("label", [""])[0].strip()
            user = form.get("user", [""])[0].strip()
            if user.rsplit("@", 1)[-1].lower() in (
                    "outlook.com", "hotmail.com", "live.com", "msn.com",
                    "outlook.jp", "hotmail.co.jp"):
                conn.close()
                self.send_html(
                    '<p>Outlook/Hotmail 不能用应用密码添加（微软已停用密码登录）。'
                    '请用左侧最下面的「＋ 添加 Outlook（OAuth）」表单添加。'
                    '<a href="/">返回</a></p>', "", self.sidebar_html())
                return
            password = "".join(form.get("password", [""])[0].split())
            host = form.get("host", [""])[0].strip()
            if not host:
                domain = user.rsplit("@", 1)[-1].lower() if "@" in user else ""
                host = IMAP_HOSTS.get(domain, "")
            if not (label and user and password and host):
                conn.close()
                self.send_html(
                    '<p>信息不全：名称、邮箱、应用密码必填；这个邮箱域名认不出 '
                    'IMAP 服务器，请手动填（如 imap.example.com）。'
                    '<a href="/">返回</a></p>', "", self.sidebar_html())
                return
            # Verify IMAP login before saving.
            try:
                imap = imaplib.IMAP4_SSL(host, 993, timeout=20)
                imap_id(imap)
                imap.login(user, password)
                imap.logout()
            except Exception as e:
                conn.close()
                self.send_html(
                    f'<p>登录验证失败，未保存：{html.escape(str(e))}<br>'
                    '检查邮箱地址和应用密码（要用应用密码，不是登录密码）。'
                    '<a href="/">返回</a></p>', "", self.sidebar_html())
                return
            name = label
            suffix = 2
            while conn.execute("SELECT 1 FROM accounts WHERE name=?",
                               (name,)).fetchone():
                name = f"{label}{suffix}"
                suffix += 1
            conn.execute(
                "INSERT INTO accounts(name,label,host,user,password) VALUES(?,?,?,?,?)",
                (name, label, host, user, encrypt_secret(password)))
            conn.commit()
            conn.close()
            threading.Thread(target=fetch_all, daemon=True).start()
            self.send_response(302)
            self.send_header("Location", "/?account=" + urllib.parse.quote(name))
            self.end_headers()
            return
        if urlparse(self.path).path == "/tg_toggle":
            if not self.authed():
                self.send_response(401)
                self.end_headers()
                return
            name = parse_qs(data).get("name", [""])[0]
            conn = db()
            conn.execute(
                "UPDATE accounts SET tg_notify=1-COALESCE(tg_notify,0) WHERE name=?",
                (name,))
            conn.commit()
            row = conn.execute(
                "SELECT COALESCE(tg_notify,0) FROM accounts WHERE name=?",
                (name,)).fetchone()
            conn.close()
            payload = str(row[0] if row else 0).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if urlparse(self.path).path == "/star":
            if not self.authed():
                self.send_response(401)
                self.end_headers()
                return
            mid = parse_qs(urlparse(self.path).query).get("id", [""])[0]
            conn = db()
            conn.execute("UPDATE mails SET starred=1-starred WHERE id=?", (mid,))
            conn.commit()
            row = conn.execute("SELECT starred FROM mails WHERE id=?",
                               (mid,)).fetchone()
            conn.close()
            payload = str(row[0] if row else 0).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if urlparse(self.path).path == "/delete":
            if not self.authed():
                self.send_response(401)
                self.end_headers()
                return
            ids = [i for i in parse_qs(data).get("ids", [""])[0].split(",")
                   if i.strip().isdigit()]
            conn = db()
            conn.execute(
                "CREATE TABLE IF NOT EXISTS deleted_mails("
                "account TEXT, uid TEXT, PRIMARY KEY(account, uid))")
            conn.executemany(
                "INSERT OR IGNORE INTO deleted_mails(account, uid)"
                " SELECT account, uid FROM mails WHERE id=?",
                [(i,) for i in ids])
            conn.executemany("DELETE FROM mails WHERE id=?",
                             [(i,) for i in ids])
            conn.commit()
            conn.close()
            payload = str(len(ids)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if urlparse(self.path).path == "/translate":
            if not self.authed():
                self.send_response(401)
                self.end_headers()
                return
            mid = parse_qs(urlparse(self.path).query).get("id", [""])[0]
            conn = db()
            row = conn.execute(
                "SELECT subject,body,is_html,translated FROM mails WHERE id=?",
                (mid,)).fetchone()
            if not row:
                conn.close()
                self.send_response(404)
                self.end_headers()
                return
            subject, body, is_html, cached = row
            if cached:
                result = cached
            else:
                text = html_to_text(body) if is_html else body
                try:
                    result = translate_text(subject + "\n\n" + text)
                except Exception as e:
                    result = f"翻译失败：{e}"
                else:
                    conn.execute("UPDATE mails SET translated=? WHERE id=?",
                                 (result, mid))
                    conn.commit()
            conn.close()
            payload = result.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if urlparse(self.path).path == "/fetch":
            if not self.authed():
                self.send_response(401)
                self.end_headers()
                return
            only = parse_qs(urlparse(self.path).query).get("account", [""])[0]
            result = fetch_all(only or None)
            body = f"收取完成 {last_fetch['time']}：{result}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    init_db()
    threading.Thread(target=poll_loop, daemon=True).start()
    print(f"mail collector on :{PORT}, polling every {POLL_SECONDS}s")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()

