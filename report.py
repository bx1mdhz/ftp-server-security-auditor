"""Markdown report export."""


def to_markdown(audit):
    lines = [f"# FTP Server Security Audit — {audit.get('name', '')}", "",
             f"**Score:** {audit.get('score')}/100  **Grade:** {audit.get('grade')}",
             "",
             "> Offline analysis of FTP config text only — no FTP server was "
             "contacted. Only audit config you own or have written permission "
             "to test. Plain FTP is unencrypted: prefer FTPS or SFTP.", "",
             "## Config summary", ""]
    cfg = audit.get("config") or {}
    for k in ("directive_count", "server_type", "anonymous_enable",
              "local_enable", "write_enable", "chroot_local_user",
              "ssl_enable", "force_local_logins_ssl", "force_local_data_ssl",
              "listen_port", "pasv_min_port", "pasv_max_port", "max_clients",
              "max_per_ip", "idle_session_timeout", "data_connection_timeout",
              "banner_set", "deny_file_set", "userlist_enable",
              "seccomp_sandbox", "hide_ids", "local_umask", "xferlog_enable"):
        if k in cfg:
            lines.append(f"- **{k}:** `{cfg[k]}`")
    lines += ["", "## Findings", ""]
    if not audit.get("findings"):
        lines.append("No findings. This FTP config looks good.")
    for f in audit.get("findings", []):
        lines += [f"### [{f['severity'].upper()}] {f['title']}", "",
                  f"**ID:** `{f.get('id', '')}`", "",
                  f.get("why", ""), "",
                  f"**Evidence:** `{f.get('evidence', '')}`", "",
                  f"**Fix:** {f['fix']}", ""]
    lines += ["---", "", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)
