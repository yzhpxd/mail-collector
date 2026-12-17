# mail-collector

把多个邮箱（AOL、Yahoo、Gmail、Outlook、QQ、163 等）汇到一个网页里看的自建邮件收取器。单个 Python 文件、只用标准库，丢到一台境外 VPS 上跑，国内打开网页就能看邮件，不用翻墙、不用在每个邮箱之间切换。

界面仿 Gmail：左侧邮箱列表、顶部搜索、邮件卡片列表、未读蓝点、星标收藏，手机上是 Gmail App 式布局（搜索条 + 侧边抽屉）。

## 功能

- 每 60 秒自动用 IMAP 收取所有已添加邮箱的新邮件；手动收取分两个按钮：「立即收取」只收当前选中的邮箱，「全部收取」最多 10 个邮箱并发收取，其余排队；收取所有文件夹（收件箱、垃圾箱、已发送等），按 Message-ID 去重，邮件时间统一换算北京时间
- 网页自助添加/删除邮箱：填名称、邮箱地址、应用密码即可，IMAP 服务器按域名自动识别（aol / yahoo / gmail / outlook / qq / 163 / 126 / vip.163 / icloud），也可手动填；网易邮箱（163 / 126 / vip.163）和 QQ 邮箱自动发送 ID 命令适配其特殊要求，密码填邮箱设置里生成的授权码，复制时带上的空格会自动去掉
- 添加时先验证 IMAP 登录，密码错不会保存
- Outlook / Hotmail 走 OAuth2 设备码授权（微软已停用 IMAP 密码/应用密码登录），收发走 Microsoft Graph 接口，不依赖邮箱的 IMAP 开关；旧版 IMAP 范围授权自动退回 IMAP 收取，重新授权一次即切换。网页里可写邮件发送（Outlook 用 Graph，其他邮箱用 SMTP）
- 批量勾选删除，删除后自动收取不会再拉回
- 邮件搜索：发件人、主题、正文；左侧栏顶部可搜索过滤邮箱（邮箱多时找起来快）
- 邮箱排序：左侧每个邮箱带序列号，按住整行拖动即可调整顺序，松手自动保存
- 一键翻译成中文（免费接口，译文缓存）
- 已读/未读、星标收藏；邮件里的链接在新标签页打开（验证类链接不会被 iframe 挡住），正文下方还列出邮件中的链接兜底
- 页面 gzip 压缩、数据库索引、列表只取正文摘要，打开快
- 访问密码保护，邮件和账号存本地 SQLite；各邮箱的应用密码/授权码加密存储，密钥自动生成在同目录 `secret.key`（600 权限），不用自己保管，密钥丢了重新添加邮箱即可

## 快速开始

需要 Python 3.9+，无第三方依赖。

```bash
git clone https://github.com/yzhpxd/mail-collector.git
cd mail-collector
cp config.example.json config.json
# 编辑 config.json：改 web_password；accounts 可留空，之后在网页里添加
python3 app.py
```

默认监听 `127.0.0.1:8765`。建议用 Caddy / Nginx 反代并开 HTTPS，例如 Caddyfile：

```
mail.example.com {
	reverse_proxy 127.0.0.1:8765
}
```

## 配置

`config.json`：

| 字段 | 说明 |
|---|---|
| `web_password` | 网页访问密码，务必改掉 |
| `port` | 监听端口，默认 8765 |
| `poll_seconds` | 自动收取间隔秒数，默认 60 |
| `accounts` | 初始邮箱列表（可选），之后可在网页里增删 |

每个邮箱要用**应用密码**登录 IMAP（AOL、Yahoo、Gmail 等都不允许第三方客户端用登录密码），在各邮箱的账号安全设置里生成。

## systemd 部署

```bash
sudo cp mail-collector.service /etc/systemd/system/
# 按实际路径改 service 里的 WorkingDirectory / ExecStart
sudo systemctl daemon-reload
sudo systemctl enable --now mail-collector
```

## 注意

- 应用密码加密后存在 `mail.db` 里，解密密钥在同目录 `secret.key`；`config.json`、`mail.db`、`secret.key` 都只留在服务器本地、设 600 权限，不要提交到 Git（`.gitignore` 已排除）。密钥和密文在同一台机器，防的是 db 文件被单独拷走，防不了整台服务器被攻破
- 翻译走免费接口，长邮件只译前约 9000 字
- 这是个人自用小工具，没有多用户、发信等功能

## License

MIT
