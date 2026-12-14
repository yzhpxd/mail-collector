#!/usr/bin/env python3
"""AOL + Yahoo mail collector: polls IMAP every 60s, serves a simple web inbox.
Stdlib only. Config in config.json next to this file (see config.example.json).
"""
import email
import base64
import hashlib
import hmac
import html
import imaplib
import json
import os
import re
import sqlite3
import urllib.parse
import urllib.request
import threading
import time
from datetime import datetime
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
        "SELECT name,label,host,user,password FROM accounts ORDER BY id").fetchall()
    conn.close()
    return [{"name": r[0], "label": r[1], "host": r[2], "user": r[3],
             "password": decrypt_secret(r[4])} for r in rows]
WEB_PASSWORD = CFG["web_password"]
PORT = int(CFG.get("port", 8765))
POLL_SECONDS = int(CFG.get("poll_seconds", 60))

AVATAR_COLORS = ["#7b1fa2", "#1976d2", "#388e3c", "#f57c00", "#c2185b",
                 "#0097a7", "#5d4037", "#455a64", "#d32f2f", "#303f9f"]

fetch_lock = threading.Lock()
last_fetch = {"time": None, "result": "尚未收取"}


def db():
    conn = sqlite3.connect(DB_PATH)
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
    cols = [r[1] for r in conn.execute("PRAGMA table_info(mails)")]
    if "translated" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN translated TEXT")
    if "is_read" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN is_read INTEGER DEFAULT 0")
    if "starred" not in cols:
        conn.execute("ALTER TABLE mails ADD COLUMN starred INTEGER DEFAULT 0")
    conn.commit()
    return conn


def decode_str(value):
    if not value:
        return ""
    parts = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            parts.append(chunk.decode(charset or "utf-8", errors="replace"))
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
            text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            if ctype == "text/html" and html_body is None:
                html_body = text
            elif ctype == "text/plain" and text_body is None:
                text_body = text
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            text = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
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

def fetch_account(acct, conn):
    new = 0
    imap = imaplib.IMAP4_SSL(acct["host"], 993, timeout=30)
    try:
        imap_id(imap)
        imap.login(acct["user"], acct["password"])
        imap_id(imap)
        typ, _ = imap.select("INBOX", readonly=True)
        if typ != "OK":
            raise RuntimeError("打开收件箱失败")
        # Only look at the most recent 50 messages each round.
        status, data = imap.uid("search", None, "ALL")
        if status != "OK":
            return 0
        uids = data[0].split()[-50:]
        known = {r[0] for r in conn.execute(
            "SELECT uid FROM mails WHERE account=?", (acct["name"],))}
        for uid in uids:
            uid_s = uid.decode()
            if uid_s in known:
                continue
            status, msg_data = imap.uid("fetch", uid, "(RFC822)")
            if status != "OK" or not msg_data or msg_data[0] is None:
                continue
            msg = email.message_from_bytes(msg_data[0][1])
            body, is_html = extract_body(msg)
            try:
                date = parsedate_to_datetime(msg.get("Date", "")).strftime("%Y-%m-%d %H:%M")
            except Exception:
                date = msg.get("Date", "")
            conn.execute(
                "INSERT OR IGNORE INTO mails(account,uid,sender,subject,date,body,is_html,fetched_at)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (acct["name"], uid_s, decode_str(msg.get("From", "")),
                 decode_str(msg.get("Subject", "(无主题)")), date, body, is_html,
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            new += 1
        conn.commit()
    finally:
        try:
            imap.logout()
        except Exception:
            pass
    return new


def fetch_all(only=None):
    if not fetch_lock.acquire(blocking=False):
        return "正在收取中"
    try:
        conn = db()
        results = []
        for acct in load_accounts():
            if only and acct["name"] != only and acct["user"] != only:
                continue
            try:
                n = fetch_account(acct, conn)
                results.append(f"{acct['name']} +{n}")
            except Exception as e:
                results.append(f"{acct['name']} 失败: {e}")
        conn.close()
        last_fetch["time"] = datetime.now().strftime("%H:%M:%S")
        last_fetch["result"] = "，".join(results)
        return last_fetch["result"]
    finally:
        fetch_lock.release()


def html_to_text(s):
    s = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", s)
    s = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>", "\n", s)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    return re.sub(r"[ \t]+", " ", re.sub(r"\n\s*\n+", "\n\n", s)).strip()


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
.status{{color:#5f6368;font-size:12px;white-space:nowrap}}
button{{background:#0b57d0;color:#fff;border:0;border-radius:20px;padding:9px 18px;
font-size:14px;cursor:pointer;white-space:nowrap}}
button:hover{{box-shadow:0 1px 4px rgba(0,0,0,.25)}}
.layout{{display:flex;max-width:1280px;margin:0 auto;align-items:flex-start;padding:0 8px}}
aside{{width:232px;flex:none;padding:6px 14px 12px 6px;position:sticky;top:62px;max-height:calc(100vh - 70px);overflow-y:auto}}
aside .box{{padding:4px 0}}
aside a{{display:flex;justify-content:space-between;align-items:center;
padding:7px 12px 7px 20px;border-radius:0 20px 20px 0;color:#202124;font-size:14px;
text-decoration:none;margin-right:8px}}
aside a:hover{{background:#e9eef6}}
aside a.on{{background:#d3e3fd;font-weight:600;color:#041e49}}
aside .cnt{{color:#5f6368;font-size:12px}}
aside .acct{{display:flex;align-items:center}}
aside .ops{{display:none;align-items:center}}
aside .acct.show-ops .ops{{display:flex}}
aside .acct a{{flex:1}}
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
.search input{{flex:1;border:0;background:none;outline:none;font-size:15px;min-width:0}}
.rmain{{flex:1;min-width:0}}
.r1{{display:flex;align-items:baseline;gap:8px}}
.r1 .from{{flex:1;width:auto}}
.r2{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:1px 0}}
.r3{{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#5f6368;font-size:13.5px}}
.dot{{width:9px;height:9px;border-radius:50%;background:#0b57d0;flex:none;align-self:center}}
.star{{background:none;color:#9aa0a6;font-size:19px;padding:2px 4px;box-shadow:none;align-self:flex-end}}
.star.on{{color:#f9ab00}}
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
 aside{{display:block;position:fixed;left:0;top:0;bottom:0;width:280px;z-index:50;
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
<button onclick="fetchNow(this,'{cur_account}')">⟳ 立即收取</button><button onclick="fetchNow(this,'')" style="background:#e8f0fe;color:#0b57d0">全部收取</button></header>
<div class="overlay" onclick="document.body.classList.remove('drawer')"></div>
<div class="layout"><aside>{sidebar}</aside><main>{content}</main></div>
<script>
async function fetchNow(btn,acct){{btn.disabled=true;btn.textContent='收取中…';
 const r=await fetch('/fetch'+(acct?'?account='+encodeURIComponent(acct):''),{{method:'POST'}});const t=await r.text();
 document.getElementById('status').textContent=t;location.reload();}}
async function starNow(btn,id){{const r=await fetch('/star?id='+id,{{method:'POST'}});
 const t=await r.text();btn.textContent=t==='1'?'★':'☆';btn.classList.toggle('on',t==='1');}}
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
        for acct in load_accounts():
            name = acct["name"]
            label = acct.get("label", name)
            on = "on" if current == name else ""
            items.append(
                '<div class="acct">'
                f'<a href="/?account={urllib.parse.quote(name)}" class="{on}" style="flex:1">'
                f'<span>✉ {html.escape(label)}</span>'
                f'<span class="cnt">{counts.get(name, 0)}</span></a>'
                '<span class="ops">'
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
            '</form></details>')
        return '<div class="box">' + "".join(items) + "</div>" + form

    def send_html(self, content, status_line="", sidebar="", q="", cur_account=""):
        body = PAGE.format(status=html.escape(status_line), content=content,
                           sidebar=sidebar, q=html.escape(q, quote=True),
                           cur_account=html.escape(cur_account, quote=True)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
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
                body_html = ('<iframe id="mailframe" sandbox="allow-same-origin" '
                             'style="width:100%;border:0;min-height:300px" '
                             'srcdoc="' + html.escape(body, quote=True) + '"></iframe>'
                             '<script>document.getElementById("mailframe").onload=function(){'
                             'try{this.style.height=(this.contentDocument.body.scrollHeight+30)+"px";}'
                             'catch(e){}};</script>')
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
        sql = ("SELECT id,account,sender,subject,date,body,is_html,is_read,starred"
               " FROM mails WHERE 1=1")
        params = []
        if account_filter:
            sql += " AND account=?"
            params.append(account_filter)
        if q:
            sql += " AND (sender LIKE ? OR subject LIKE ? OR body LIKE ?)"
            params += [f"%{q}%"] * 3
        sql += " ORDER BY id DESC LIMIT 200"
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
            title = f'{html.escape(account_filter)} 收件箱 · {len(rows)} 封'
        else:
            title = f'所有收件箱 · {len(rows)} 封'
        toolbar = (f'<div class="toolbar"><span>{title}</span>'
                   f'<span style="margin-left:auto">每 {POLL_SECONDS} 秒自动收取</span></div>')
        if not rows:
            hint = "没有搜到，换个关键词试试。" if q else "还没有邮件，点上面「立即收取」试试。"
            content = toolbar + f'<div class="empty">{hint}</div>'
        else:
            parts = [toolbar]
            for r in rows:
                snippet = (html_to_text(r[5]) if r[6] else r[5]).replace("\n", " ")[:90]
                sender_name = re.sub(r"\s*<[^>]*>", "", r[2]).strip().strip('"') or r[2]
                initial = html.escape((sender_name[:1] or "?").upper())
                color = AVATAR_COLORS[sum(r[2].encode()) % len(AVATAR_COLORS)]
                cls = "read" if r[7] else "unread"
                dot = "" if r[7] else '<span class="dot"></span>'
                star_cls = "star on" if r[8] else "star"
                star_ch = "★" if r[8] else "☆"
                parts.append(
                    f'<div class="row {cls}" onclick="location.href=\'/mail?id={r[0]}\'">'
                    f'<span class="avatar" style="background:{color}">{initial}</span>'
                    f'<div class="rmain"><div class="r1">'
                    f'<span class="from">{html.escape(sender_name)}</span>'
                    f'<span class="date">{html.escape(r[4][5:] if len(r[4]) > 10 else r[4])}</span>'
                    f'{dot}</div>'
                    f'<div class="r2"><span class="tag">{html.escape(r[1])}</span>'
                    f'<span class="subj">{html.escape(r[3])}</span></div>'
                    f'<div class="r3">{html.escape(snippet)}</div></div>'
                    f'<button class="{star_cls}" onclick="event.stopPropagation();'
                    f'starNow(this,{r[0]})">{star_ch}</button>'
                    f'</div>')
            content = "".join(parts)
        self.send_html(content, status_line, self.sidebar_html(account_filter), q, account_filter)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length).decode(errors="replace")
        if self.path == "/login":
            password = parse_qs(data).get("password", [""])[0]
            if password == WEB_PASSWORD:
                token = hashlib.sha256(WEB_PASSWORD.encode()).hexdigest()
                self.send_response(302)
                self.send_header("Set-Cookie", f"auth={token}; Path=/; Max-Age=2592000; HttpOnly")
                self.send_header("Location", "/")
                self.end_headers()
            else:
                self.send_html('<p style="text-align:center;margin-top:80px">密码不对 '
                               '<a href="/login">重试</a></p>')
            return
        if self.path in ("/accounts/add", "/accounts/delete", "/accounts/rename"):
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
    db().close()
    threading.Thread(target=poll_loop, daemon=True).start()
    print(f"mail collector on :{PORT}, polling every {POLL_SECONDS}s")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
