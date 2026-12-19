# FTP Server Security Auditor

Offline security audit of an FTP server config **you own** — `vsftpd.conf`
(and ProFTPD-style `proftpd.conf`). Paste or upload the config text and get a
score (0–100), a grade (A–F), and findings with severity, evidence and a fix
for each problem.

> ⚠️ **Plain FTP is unencrypted**: usernames, passwords and files travel in
> clear text. Prefer **SFTP** (SSH) or **FTPS** (explicit TLS) and disable
> plain FTP. Only audit config you own or have written permission to test.
> This tool never connects to an FTP server or any network — it only reads
> config text, and the raw config is not stored (only the summary + findings).

## What it checks

- **Encryption** — `ssl_enable`/FTPS, `force_local_logins_ssl`,
  `force_local_data_ssl`, anonymous TLS, `require_ssl_reuse`, SSLv2/SSLv3 and
  TLS 1.0/1.1, weak ciphers, certificate/key paths, implicit FTPS
- **Anonymous access** — `anonymous_enable` (vsftpd default is **YES**!),
  anonymous upload/mkdir/delete, `anon_world_readable_only`, anonymous rate
- **Users & chroot** — `local_enable`, `write_enable`, `chroot_local_user`
  (ProFTPD `DefaultRoot`), `allow_writeable_chroot`, guest/virtual users,
  `virtual_use_local_privs`, root login, `nopriv_user`, `check_shell`
- **Passive/active mode** — `pasv_min_port`/`pasv_max_port` range (unset,
  invalid, privileged, too small/wide), `port_promiscuous` (FXP bounce),
  `pasv_promiscuous`, listen port
- **Limits & timeouts** — `max_clients`, `max_per_ip`,
  `idle_session_timeout`, `data_connection_timeout`, accept/connect
  timeouts, `max_login_fails`, `delay_failed_login`, rate limits
- **Banner & file protection** — `ftpd_banner` (missing / reveals version),
  `deny_file`, `hide_file`, `force_dot_files`, userlist allowlist vs denylist
- **Hardening** — `seccomp_sandbox`, `hide_ids`, `local_umask`/`anon_umask`,
  `file_open_mode`, `xferlog_enable`/`dual_log_enable`, `ls_recurse_enable`,
  ASCII mode, upload locking, `chown_uploads`, broad FTP roots
- **Hygiene** — invalid boolean/numeric values, duplicate directives,
  unrecognised (possibly misspelled) directives

ProFTPD directives are understood too (`DefaultRoot`, `TLSEngine`,
`TLSRequired`, `PassivePorts`, `MaxClientsPerHost`, `TimeoutIdle`,
`ServerIdent`, `Umask`, `RootLogin`, `AllowForeignAddress`, `<Anonymous>`
blocks, …).

## Run the web UI

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131
```

Try the built-in demos first: **good** (hardened FTPS), **mixed** (plain FTP
with some limits), **bad** (open anonymous FTP). Audit history is kept in a
local SQLite file (`ftp_audits.db`) and each audit can be downloaded as a
Markdown report.

## CLI

```bash
python cli.py --list-demos
python cli.py --demo good
python cli.py --file /etc/vsftpd.conf --name "My server" --out report.md
python cli.py --list          # saved audits
python cli.py --demo bad --no-save
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

## Score

Start at 100; each finding subtracts: critical −25, high −15, medium −8,
low −3, info −0 (floor 0). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.

## License

MIT — Copyright (c) 2026 KADIM Mohamed

BY: KADIM Mohamed
