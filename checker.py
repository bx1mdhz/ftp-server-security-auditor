"""Offline security audit of vsftpd.conf / ProFTPD-style FTP config text.

This module NEVER connects to an FTP server or any network. It only reads
config text you own (or have written permission to test) and reports risky
settings. Plain FTP sends usernames, passwords and files unencrypted, so the
single most important recommendation is usually: use FTPS (explicit TLS) or,
better, SFTP, and disable plain FTP.
"""
import re

SEVERITY_PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

TRUE_VALUES = {"yes", "true", "on", "1"}
FALSE_VALUES = {"no", "false", "off", "0"}

# ProFTPD / generic directive name -> canonical vsftpd-style name.
ALIASES = {
    "defaultroot": "chroot_local_user",       # value "~" etc. means chroot on
    "tlse": "ssl_enable",
    "tlsengine": "ssl_enable",
    "tlsrequired": "force_local_logins_ssl",  # on/auth/data values handled below
    "passiveports": "pasv_range",
    "maxclientsperhost": "max_per_ip",
    "maxclients": "max_clients",
    "maxinstances": "max_clients",
    "timeoutidle": "idle_session_timeout",
    "timeoutstalled": "data_connection_timeout",
    "timeoutnotransfer": "idle_session_timeout",
    "serverident": "ftpd_banner",
    "transferlog": "xferlog_file",
    "extendedlog": "xferlog_file",
    "umask": "local_umask",
    "allowoverwrite": "allow_overwrite",
    "requirevalidshell": "check_shell",
    "rootlogin": "root_login",
    "allowforeignaddress": "port_promiscuous",
    "hidenoaccess": "hide_ids",
    "maxloginattempts": "max_login_fails",
    "port": "listen_port",
    "servername": "server_name",
    "defaultserver": "default_server",
    "authpam": "auth_pam",
    "tlsrsacertificatefile": "rsa_cert_file",
    "tlsrsacertificatekeyfile": "rsa_private_key_file",
    "tlsprotocol": "tls_protocol",
    "denyfilter": "deny_file",
    "listoptions": "list_options",
    "allowstore restart": "allow_store_restart",
}

# Directives whose value should be a boolean (yes/no style).
BOOL_DIRECTIVES = {
    "anonymous_enable", "local_enable", "write_enable", "chroot_local_user",
    "allow_writeable_chroot", "ssl_enable", "require_ssl_reuse",
    "force_local_data_ssl", "force_local_logins_ssl", "force_anon_data_ssl",
    "force_anon_logins_ssl", "anon_upload_enable", "anon_mkdir_write_enable",
    "anon_other_write_enable", "anon_world_readable_only", "pasv_enable",
    "port_enable", "xferlog_enable", "dual_log_enable", "log_ftp_protocol",
    "userlist_enable", "userlist_deny", "seccomp_sandbox", "hide_ids",
    "guest_enable", "virtual_use_local_privs", "run_as_launching_user",
    "check_shell", "ls_recurse_enable", "port_promiscuous",
    "pasv_promiscuous", "download_enable", "ascii_upload_enable",
    "ascii_download_enable", "lock_upload_files", "delete_failed_uploads",
    "chown_uploads", "session_support", "tcp_wrappers", "listen",
    "listen_ipv6", "background", "implicit_ssl", "allow_anon_ssl",
    "ssl_sslv2", "ssl_sslv3", "ssl_tlsv1", "ssl_tlsv1_1", "ssl_tlsv1_2",
    "ssl_tlsv1_3", "chroot_list_enable", "dirlist_enable",
    "dirmessage_enable", "text_userdb_names", "use_localtime",
    "isolate_network", "isolate", "pam_service_name_set", "root_login",
    "allow_overwrite", "auth_pam", "default_server", "debug_ssl",
    "ssl_request_cert", "require_cert", "validate_cert", "force_dot_files",
    "tilde_user_enable", "mdtm_write", "chmod_enable", "anon_allow_writes",
}

NUM_DIRECTIVES = {
    "listen_port", "pasv_min_port", "pasv_max_port", "max_clients",
    "max_per_ip", "idle_session_timeout", "data_connection_timeout",
    "accept_timeout", "connect_timeout", "max_login_fails",
    "delay_failed_login", "delay_successful_login", "local_max_rate",
    "anon_max_rate", "ftp_data_port", "trans_chunk_size", "max_instances",
}

KNOWN_DIRECTIVES = BOOL_DIRECTIVES | NUM_DIRECTIVES | {
    "ftpd_banner", "banner_file", "deny_file", "hide_file", "userlist_file",
    "chroot_list_file", "local_umask", "anon_umask", "file_open_mode",
    "rsa_cert_file", "rsa_private_key_file", "dsa_cert_file",
    "dsa_private_key_file", "ca_certs_file", "ssl_ciphers", "pasv_address",
    "listen_address", "listen_address6", "local_root", "anon_root",
    "nopriv_user", "guest_username", "chown_username", "cmds_allowed",
    "cmds_denied", "pam_service_name", "user_config_dir", "xferlog_file",
    "vsftpd_log_file", "banned_email_file", "email_password_file",
    "secure_chroot_dir", "ftp_username", "pasv_range", "server_name",
    "tls_protocol", "list_options", "allow_store_restart", "max_per_ip",
    "user_sub_token", "local_root_template", "setproctitle_enable",
    "passwd_chroot_enable", "check_password", "guest_password",
    "deny_email_enable", "secure_email_list_enable", "one_process_model",
    "ssl_enable_set", "force_local_data_ssl_set", "max_clients_set",
}


def _norm_key(raw):
    return re.sub(r"[^a-z0-9]+", "_", raw.strip().lower()).strip("_")


def parse_config(text):
    """Parse vsftpd (key=value) and ProFTPD (Directive value) config text.

    Returns (directives, duplicates, proftpd_style) where directives maps a
    canonical name to its raw string value (last occurrence wins, like the
    real servers) and duplicates lists canonical names seen more than once.
    Comment lines (# or ;) and ProFTPD block tags (<Limit>, </Anonymous>)
    are handled; an <Anonymous ...> block counts as anonymous enabled.
    """
    directives = {}
    duplicates = []
    proftpd_style = False
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        # Strip trailing comment only when clearly separated (vsftpd has no
        # inline comments, but pasted configs often do).
        if " #" in line:
            line = line.split(" #", 1)[0].rstrip()
        if line.startswith("<"):
            tag = line.strip("<>/ ").split()[0].lower() if line.strip("<>/ ") else ""
            if tag == "anonymous":
                proftpd_style = True
                directives["anonymous_enable"] = "YES"
            elif tag in ("limit", "directory", "global", "virtualhost",
                         "anonymous", "ifmodule", "ifdefine"):
                proftpd_style = True
            continue
        if "=" in line and " " not in line.split("=", 1)[0]:
            key, _, value = line.partition("=")
        else:
            parts = line.split(None, 1)
            if len(parts) == 1:
                key, value = parts[0], ""
            else:
                key, value = parts
            if key[:1].isupper() or _norm_key(key) in ALIASES:
                proftpd_style = True
        key_n = _norm_key(key)
        value = value.strip().strip('"').strip("'")
        canonical = ALIASES.get(key_n.replace("_", ""), key_n)
        # ProFTPD value translations.
        if canonical == "chroot_local_user" and key_n.replace("_", "") == "defaultroot":
            value = "NO" if value.lower() in ("", "none", "off", "no") else "YES"
        if canonical == "force_local_logins_ssl" and key_n.replace("_", "") == "tlsrequired":
            low = value.lower()
            directives["force_local_data_ssl"] = (
                "YES" if low in ("on", "data", "auth+data") else "NO")
            value = "YES" if low in ("on", "auth", "auth+data") else "NO"
        if canonical == "pasv_range":
            nums = re.findall(r"\d+", value)
            if len(nums) >= 2:
                directives["pasv_min_port"] = nums[0]
                directives["pasv_max_port"] = nums[1]
            continue
        if canonical in directives and canonical not in duplicates:
            duplicates.append(canonical)
        directives[canonical] = value
    return directives, duplicates, proftpd_style


def _bool(directives, name, default=None):
    """True/False for a boolean directive, or default when absent/invalid."""
    if name not in directives:
        return default
    v = directives[name].strip().lower()
    if v in TRUE_VALUES:
        return True
    if v in FALSE_VALUES:
        return False
    return default


def _num(directives, name, default=None):
    if name not in directives:
        return default
    try:
        return int(float(directives[name].strip()))
    except (ValueError, AttributeError):
        return default


def _grade(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit_text(text, name="My FTP config"):
    """Audit FTP config text. Returns dict(name, score, grade, findings, config)."""
    if text is None:
        text = ""
    if not isinstance(text, str):
        raise TypeError("config text must be a string")
    d, duplicates, proftpd_style = parse_config(text)
    findings = []
    seen = set()

    def add(fid, severity, title, why, evidence, fix):
        if fid in seen:
            return
        seen.add(fid)
        findings.append({"id": fid, "severity": severity, "title": title,
                         "why": why, "evidence": str(evidence), "fix": fix})

    def ev(key):
        return f"{key}={d[key]}" if key in d else f"{key} not set"

    if not d:
        add("no_directives", "medium", "No FTP directives found",
            "The text contains no recognisable FTP server directives, so "
            "nothing could be checked. Server defaults would apply, and "
            "vsftpd defaults allow anonymous login.",
            "0 directives parsed",
            "Paste your real vsftpd.conf (usually /etc/vsftpd.conf) or "
            "proftpd.conf and audit again.")

    # --- Encryption: plain FTP is the big one -------------------------------
    ssl = _bool(d, "ssl_enable", False)
    implicit = _bool(d, "implicit_ssl", False)
    if not ssl:
        add("plaintext_ftp", "high", "Plain FTP: passwords and files are unencrypted",
            "Without FTPS (TLS), FTP sends usernames, passwords and file "
            "contents in clear text. Anyone on the network path can read or "
            "steal them. Prefer SFTP (SSH) where possible.",
            ev("ssl_enable"),
            "Enable FTPS: ssl_enable=YES with a valid certificate, force "
            "TLS for logins and data (force_local_logins_ssl=YES, "
            "force_local_data_ssl=YES), or move users to SFTP and disable FTP.")
    else:
        if not _bool(d, "force_local_logins_ssl", False):
            add("force_logins_ssl_off", "medium",
                "FTPS available but plain logins still allowed",
                "ssl_enable=YES alone does not stop clients logging in over "
                "plain FTP and exposing their password.",
                ev("force_local_logins_ssl"),
                "Set force_local_logins_ssl=YES so logins require TLS.")
        if not _bool(d, "force_local_data_ssl", False):
            add("force_data_ssl_off", "medium",
                "FTPS data channel not forced to use TLS",
                "Files may still transfer in clear text even when the login "
                "used TLS.",
                ev("force_local_data_ssl"),
                "Set force_local_data_ssl=YES so file transfers require TLS.")
        if _bool(d, "anonymous_enable", False) and not _bool(
                d, "force_anon_logins_ssl", False):
            add("force_anon_ssl_off", "low",
                "Anonymous logins not forced to use TLS",
                "Anonymous sessions can still use plain FTP.",
                ev("force_anon_logins_ssl"),
                "Disable anonymous access, or set force_anon_logins_ssl=YES "
                "and force_anon_data_ssl=YES.")
        if not d.get("rsa_cert_file") and not d.get("dsa_cert_file"):
            add("ssl_cert_missing", "medium", "FTPS enabled but no certificate file set",
                "Without rsa_cert_file the server may fail to start or use a "
                "default/self-signed certificate clients cannot verify.",
                ev("rsa_cert_file"),
                "Set rsa_cert_file to a valid certificate (e.g. from Let's "
                "Encrypt) and rsa_private_key_file to its key, key readable "
                "only by root (chmod 600).")
        elif not d.get("rsa_private_key_file") and not d.get("dsa_private_key_file"):
            add("ssl_key_missing", "low", "No separate FTPS private key file set",
                "The key may be bundled in the certificate file; make sure "
                "that file is readable only by root.",
                ev("rsa_private_key_file"),
                "Set rsa_private_key_file and chmod 600 the key file.")
        for key, label in (("rsa_cert_file", "certificate"),
                           ("rsa_private_key_file", "private key")):
            path = d.get(key, "")
            if path.startswith(("/tmp/", "/var/tmp/", "/home/")):
                add(f"ssl_{label.replace(' ', '_')}_path", "low",
                    f"FTPS {label} stored in a risky location",
                    "Certificates and especially private keys should live in "
                    "a root-only directory, not /tmp or a home directory.",
                    ev(key),
                    "Move it under /etc/ssl (key: /etc/ssl/private, chmod 600).")
        if _bool(d, "require_ssl_reuse", None) is False:
            add("ssl_reuse_not_required", "low",
                "require_ssl_reuse=NO weakens FTPS session binding",
                "Not requiring SSL session reuse on the data channel can "
                "allow data-connection hijacking, though some old clients "
                "need it off to work at all.",
                ev("require_ssl_reuse"),
                "Set require_ssl_reuse=YES if your clients support it; "
                "otherwise document why it is off.")
        if _bool(d, "debug_ssl", False):
            add("debug_ssl_on", "low", "debug_ssl=YES may log sensitive TLS details",
                "Verbose SSL debugging can leak session information into logs.",
                ev("debug_ssl"), "Set debug_ssl=NO in production.")
    for key, label in (("ssl_sslv2", "SSLv2"), ("ssl_sslv3", "SSLv3")):
        if _bool(d, key, False):
            add(f"weak_protocol_{key}", "high", f"{label} is enabled",
                f"{label} is broken and must never be offered.",
                ev(key), f"Set {key}=NO; allow TLS 1.2 or newer only.")
    if _bool(d, "ssl_tlsv1", False) or _bool(d, "ssl_tlsv1_1", False):
        add("weak_tls_version", "low", "TLS 1.0/1.1 allowed",
            "TLS 1.0 and 1.1 are deprecated and weak.",
            ev("ssl_tlsv1") + ", " + ev("ssl_tlsv1_1"),
            "Disable TLS 1.0/1.1; require TLS 1.2+ (ssl_tlsv1_2=YES).")
    proto = d.get("tls_protocol", "").lower()
    if proto and any(v in proto for v in ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1")) \
            and "tlsv1.2" not in proto and "tlsv1.3" not in proto:
        add("weak_tls_protocol_list", "medium", "TLSProtocol allows only old protocols",
            "Only deprecated SSL/TLS versions are allowed.",
            ev("tls_protocol"),
            "Use TLSProtocol TLSv1.2 TLSv1.3 (ProFTPD).")
    ciphers = d.get("ssl_ciphers", "").lower()
    if ciphers and any(w in ciphers for w in ("null", "export", "des", "rc4", "md5", "low")):
        add("weak_ciphers", "medium", "Weak TLS ciphers configured",
            "ssl_ciphers mentions NULL/EXPORT/DES/RC4/MD5/LOW ciphers.",
            ev("ssl_ciphers"),
            "Use a strong list, e.g. ssl_ciphers=HIGH:!aNULL:!MD5:!RC4.")
    if implicit:
        add("implicit_ftps", "info", "Implicit FTPS in use",
            "Implicit FTPS (usually port 990) is non-standard; explicit "
            "FTPS on port 21 with AUTH TLS is preferred for compatibility.",
            ev("implicit_ssl"),
            "Prefer explicit FTPS unless your clients require implicit.")

    # --- Anonymous access ----------------------------------------------------
    anon = _bool(d, "anonymous_enable", None)
    if anon is True:
        add("anonymous_enabled", "critical", "Anonymous FTP login is enabled",
            "Anyone on the internet can log in without a password, browse "
            "files and possibly upload malware or warez.",
            ev("anonymous_enable"),
            "Set anonymous_enable=NO unless you run a deliberate public "
            "mirror; if you must, make it read-only, chrooted and rate-limited.")
    elif anon is None and d:
        add("anonymous_default", "high",
            "anonymous_enable not set (vsftpd default is YES)",
            "vsftpd enables anonymous login by default, so a missing line "
            "can silently leave the server open to everyone.",
            ev("anonymous_enable"),
            "Add anonymous_enable=NO explicitly.")
    for key, title in (
            ("anon_upload_enable", "Anonymous uploads are allowed"),
            ("anon_mkdir_write_enable", "Anonymous users can create directories"),
            ("anon_other_write_enable", "Anonymous users can rename/delete files")):
        if _bool(d, key, False):
            add(key, "critical", title,
                "Unauthenticated strangers can write to your server — a "
                "classic route to malware hosting and disk filling.",
                ev(key), f"Set {key}=NO and anonymous_enable=NO.")
    if anon and _bool(d, "anon_world_readable_only", True) is False:
        add("anon_world_readable_off", "medium",
            "Anonymous users can read files that are not world-readable",
            "anon_world_readable_only=NO lets anonymous users read files "
            "owned by the ftp user even without world-read permission.",
            ev("anon_world_readable_only"),
            "Set anon_world_readable_only=YES, or disable anonymous access.")
    if anon and _bool(d, "write_enable", False):
        add("anon_plus_write", "high",
            "Anonymous login combined with write_enable=YES",
            "Global writes plus anonymous access makes accidental public "
            "write access much more likely.",
            ev("anonymous_enable") + ", " + ev("write_enable"),
            "Disable anonymous access; keep writes for named local users only.")
    anon_rate = _num(d, "anon_max_rate", None)
    if anon and (anon_rate is None or anon_rate == 0):
        add("anon_rate_unlimited", "low", "Anonymous bandwidth is unlimited",
            "A public FTP mirror without a rate limit can saturate your link.",
            ev("anon_max_rate"),
            "Set anon_max_rate to a sensible bytes/second cap.")

    # --- Local users, writes, chroot ----------------------------------------
    local = _bool(d, "local_enable", None)
    if local is False and not anon and not _bool(d, "guest_enable", False):
        add("no_login_method", "low", "No login method appears enabled",
            "local_enable=NO, anonymous off and no guest/virtual users: "
            "nobody may be able to log in at all.",
            ev("local_enable"),
            "Set local_enable=YES for system users, or configure virtual users.")
    if _bool(d, "write_enable", False):
        add("write_enabled", "info", "Writes are enabled for logged-in users",
            "write_enable=YES is often needed, but confirm every account "
            "really needs upload/delete rights.",
            ev("write_enable"),
            "Keep write_enable=YES only if uploads are required; otherwise NO.")
    chroot = _bool(d, "chroot_local_user", None)
    if chroot is not True:
        add("chroot_off", "high", "Local users are not chrooted to their home",
            "Without chroot, a logged-in FTP user can browse the whole "
            "filesystem (config files, other users' homes) as far as Unix "
            "permissions allow.",
            ev("chroot_local_user"),
            "Set chroot_local_user=YES (ProFTPD: DefaultRoot ~) and make "
            "home directories not writable at the top level, or use "
            "allow_writeable_chroot only with care.")
    elif _bool(d, "allow_writeable_chroot", False):
        add("writeable_chroot", "medium", "allow_writeable_chroot=YES",
            "A writable chroot root weakens the jail and was the cause of "
            "past vsftpd breakouts; vsftpd refuses it by default for a reason.",
            ev("allow_writeable_chroot"),
            "Prefer a non-writable home root with a writable subdirectory; "
            "set allow_writeable_chroot=NO.")
    if _bool(d, "chroot_list_enable", False) and not d.get("chroot_list_file"):
        add("chroot_list_no_file", "low", "chroot_list_enable without a list file",
            "The exception list file is not configured.",
            ev("chroot_list_file"),
            "Set chroot_list_file=/etc/vsftpd.chroot_list and keep it short.")
    if _bool(d, "guest_enable", False):
        add("guest_enabled", "medium", "Guest (virtual) users are enabled",
            "Guest logins map many accounts onto one system user; a mistake "
            "can expose every guest's files to each other.",
            ev("guest_enable"),
            "Use guest_enable only with per-user chroots (user_sub_token) "
            "and a dedicated guest_username.")
    if _bool(d, "virtual_use_local_privs", False):
        add("virtual_local_privs", "high",
            "virtual_use_local_privs=YES gives virtual users local privileges",
            "Virtual users gain the file permissions of local users, "
            "defeating much of the isolation virtual users are for.",
            ev("virtual_use_local_privs"),
            "Set virtual_use_local_privs=NO unless you fully understand the risk.")
    if _bool(d, "root_login", False):
        add("root_login", "critical", "Root FTP login is allowed",
            "Logging in as root over FTP (especially plain FTP) hands over "
            "the whole machine if the password leaks.",
            ev("root_login"), "Disable root login (ProFTPD RootLogin off); "
            "use a normal user plus sudo/SSH.")
    if d.get("nopriv_user", "").lower() == "root":
        add("nopriv_user_root", "high", "nopriv_user is root",
            "The unprivileged helper user must not be root.",
            ev("nopriv_user"), "Set nopriv_user to a dedicated user such as nobody/ftpsecure.")
    if _bool(d, "run_as_launching_user", False):
        add("run_as_launching_user", "critical",
            "run_as_launching_user=YES runs the server as your user",
            "This debug option removes privilege separation.",
            ev("run_as_launching_user"), "Remove run_as_launching_user (debug only).")
    if _bool(d, "check_shell", True) is False:
        add("check_shell_off", "low", "check_shell=NO / RequireValidShell off",
            "Users with /bin/false or nologin shells can still log in via "
            "FTP, which may surprise you for service accounts.",
            ev("check_shell"),
            "Keep shell checking on, or maintain an explicit userlist allowlist.")

    # --- Passive ports / active mode ----------------------------------------
    if _bool(d, "pasv_enable", True) is False:
        add("pasv_disabled", "low", "Passive mode is disabled",
            "Clients must use active mode, which fails behind most NAT/"
            "firewalls and makes the server connect back to clients.",
            ev("pasv_enable"),
            "Set pasv_enable=YES and restrict pasv_min_port/pasv_max_port.")
    pmin, pmax = _num(d, "pasv_min_port"), _num(d, "pasv_max_port")
    if pmin is None or pmax is None:
        add("pasv_range_unset", "medium", "Passive port range is not restricted",
            "Without pasv_min_port/pasv_max_port the server can use almost "
            "any high port, so firewall rules must be wide open.",
            ev("pasv_min_port") + ", " + ev("pasv_max_port"),
            "Set a small range, e.g. pasv_min_port=40000 pasv_max_port=40100, "
            "and open only that range in the firewall.")
    else:
        if pmin > pmax:
            add("pasv_range_invalid", "high", "Passive port range is invalid",
                "pasv_min_port is greater than pasv_max_port; passive "
                "transfers will fail.",
                f"pasv_min_port={pmin}, pasv_max_port={pmax}",
                "Swap/fix the values so min <= max.")
        if pmin < 1024:
            add("pasv_privileged_ports", "medium",
                "Passive range includes privileged ports (<1024)",
                "Low ports can clash with system services and need privilege.",
                f"pasv_min_port={pmin}",
                "Start the passive range above 1024, e.g. 40000.")
        if pmax > 65535 or pmin < 1:
            add("pasv_range_out_of_bounds", "high",
                "Passive port range is outside 1-65535",
                "Invalid port numbers will break passive mode.",
                f"pasv_min_port={pmin}, pasv_max_port={pmax}",
                "Keep both ports between 1025 and 65535.")
        size = pmax - pmin + 1
        if 0 < size < 10:
            add("pasv_range_too_small", "low", "Passive port range is very small",
                "Fewer than 10 passive ports can run out under parallel transfers.",
                f"{size} ports ({pmin}-{pmax})",
                "Allow roughly 2x your max_clients passive ports.")
        if size > 1000:
            add("pasv_range_too_wide", "low", "Passive port range is very wide",
                "A range over 1000 ports widens firewall exposure for no benefit.",
                f"{size} ports ({pmin}-{pmax})",
                "Shrink the range to what max_clients needs (e.g. 100 ports).")
    if _bool(d, "port_promiscuous", False):
        add("port_promiscuous", "high", "FXP / port_promiscuous is enabled",
            "Allowing PORT to third-party addresses enables FTP bounce "
            "attacks against other machines.",
            ev("port_promiscuous"),
            "Set port_promiscuous=NO (ProFTPD: AllowForeignAddress off).")
    if _bool(d, "pasv_promiscuous", False):
        add("pasv_promiscuous", "medium", "pasv_promiscuous=YES",
            "Data connections are accepted from any IP, not just the "
            "logged-in client, allowing session hijacking.",
            ev("pasv_promiscuous"), "Set pasv_promiscuous=NO.")
    port = _num(d, "listen_port", 21)
    if port is not None and port not in (21, 990):
        add("nonstandard_port", "info", f"FTP listens on non-standard port {port}",
            "A non-standard port reduces casual scanning but is not a "
            "security control by itself.",
            ev("listen_port"), "Keep it if clients are configured for it; "
            "do not rely on it instead of FTPS/SFTP.")
    if port is not None and (port < 1 or port > 65535):
        add("listen_port_invalid", "high", "listen_port is invalid",
            "Port must be between 1 and 65535.", ev("listen_port"),
            "Set listen_port=21 (explicit FTPS) or 990 (implicit).")
    if _bool(d, "listen", None) is False and _bool(d, "listen_ipv6", None) is False:
        add("not_listening", "info", "Standalone listen mode is off",
            "The server may be started by inetd/systemd socket activation; "
            "make sure that path is intentional.",
            ev("listen"), "Set listen=YES for standalone mode, or document "
            "the socket-activation setup.")

    # --- Limits and timeouts --------------------------------------------------
    mc = _num(d, "max_clients", None)
    if mc is None or mc == 0:
        add("max_clients_unlimited", "medium", "max_clients is unlimited",
            "Unlimited simultaneous connections make denial-of-service "
            "and password-guessing much easier.",
            ev("max_clients"), "Set max_clients to what you need, e.g. 50.")
    elif mc > 500:
        add("max_clients_high", "low", "max_clients is very high",
            "More than 500 simultaneous FTP sessions is rarely needed.",
            ev("max_clients"), "Lower max_clients to a realistic value.")
    mpi = _num(d, "max_per_ip", None)
    if mpi is None or mpi == 0:
        add("max_per_ip_unlimited", "medium", "max_per_ip is unlimited",
            "One address can open unlimited sessions (brute force / DoS).",
            ev("max_per_ip"), "Set max_per_ip, e.g. 5.")
    elif mpi > 20:
        add("max_per_ip_high", "low", "max_per_ip is high",
            "More than 20 sessions from one IP is rarely legitimate.",
            ev("max_per_ip"), "Lower max_per_ip (e.g. 5).")
    for key, label, suggest in (
            ("idle_session_timeout", "Idle session timeout", 300),
            ("data_connection_timeout", "Data connection timeout", 120)):
        val = _num(d, key, None)
        if val is None or val == 0:
            add(f"{key}_unset", "medium", f"{label} is not set / unlimited",
                "Idle or stalled sessions can hold slots forever, "
                "helping denial-of-service.",
                ev(key), f"Set {key}={suggest}.")
        elif val > 1800:
            add(f"{key}_long", "low", f"{label} is very long ({val}s)",
                "Sessions stay open over 30 minutes without activity.",
                ev(key), f"Lower {key} (e.g. {suggest}).")
    for key in ("accept_timeout", "connect_timeout"):
        if key not in d:
            add(f"{key}_unset", "low", f"{key} is not set",
                "Default connect/accept timeouts may hold half-open "
                "connections longer than needed.",
                ev(key), f"Set {key}=60.")
    mlf = _num(d, "max_login_fails", None)
    if mlf is None:
        add("max_login_fails_unset", "low", "max_login_fails is not set",
            "Relying on the default login-failure limit; set it explicitly "
            "so brute-force behaviour is known.",
            ev("max_login_fails"), "Set max_login_fails=3.")
    elif mlf > 5:
        add("max_login_fails_high", "medium", "max_login_fails is high",
            "Many password guesses are allowed per connection.",
            ev("max_login_fails"), "Set max_login_fails=3 and use fail2ban.")
    dfl = _num(d, "delay_failed_login", None)
    if dfl is None or dfl == 0:
        add("delay_failed_login_off", "low", "No delay after failed logins",
            "Instant retries speed up password guessing.",
            ev("delay_failed_login"), "Set delay_failed_login=3 (seconds).")
    rate = _num(d, "local_max_rate", None)
    if rate is not None and rate == 0:
        add("local_rate_unlimited", "info", "Local user bandwidth is unlimited",
            "local_max_rate=0 means no cap; fine for trusted users, "
            "risky on a small link.", ev("local_max_rate"),
            "Consider a per-user rate cap if the link is shared.")

    # --- Banner, deny/hide, userlist -----------------------------------------
    banner = d.get("ftpd_banner", "")
    if not banner and not d.get("banner_file"):
        add("banner_missing", "low", "No login banner is configured",
            "A banner stating authorised use only supports enforcement "
            "and warns off casual visitors.",
            ev("ftpd_banner"),
            "Set ftpd_banner=Authorized use only. All activity is logged.")
    elif re.search(r"(vsftpd|proftpd|pure-?ftpd|filezilla|\d+\.\d+(\.\d+)?)",
                   banner, re.I):
        add("banner_reveals_version", "low", "Banner reveals server software/version",
            "Version banners help attackers pick known exploits.",
            "ftpd_banner contains a product name or version number",
            "Use a generic banner with no product or version, e.g. "
            "ftpd_banner=Authorized use only.")
    deny = d.get("deny_file", "")
    if not deny:
        add("deny_file_missing", "medium", "deny_file is not set",
            "Sensitive files (.env, .git, keys, backups) can be downloaded "
            "if they sit under an FTP home.",
            ev("deny_file"),
            "Set deny_file to block secrets, e.g. "
            "deny_file={.env,.git,*.pem,*.key,*.sql}.")
    elif not any(w in deny.lower() for w in ("env", "git", "pem", "key", "passwd")):
        add("deny_file_weak", "low", "deny_file does not mention common secrets",
            "The deny pattern does not cover .env/.git/keys.",
            ev("deny_file"),
            "Add .env, .git, *.pem and *.key to deny_file.")
    if not d.get("hide_file"):
        add("hide_file_missing", "info", "hide_file is not set",
            "Hiding dotfiles reduces accidental exposure; deny_file is "
            "the stronger control.", ev("hide_file"),
            "Consider hide_file={.env,.git} alongside deny_file.")
    if _bool(d, "force_dot_files", False):
        add("force_dot_files", "low", "force_dot_files=YES lists dotfiles",
            "Dotfiles such as .env become visible in listings.",
            ev("force_dot_files"), "Set force_dot_files=NO.")
    ul = _bool(d, "userlist_enable", None)
    if ul is not True:
        add("userlist_disabled", "low", "userlist is not enabled",
            "Without a userlist you cannot easily allowlist FTP users or "
            "block system accounts (root, daemon, ...).",
            ev("userlist_enable"),
            "Set userlist_enable=YES, userlist_deny=NO (allowlist) and "
            "userlist_file=/etc/vsftpd.user_list with only real FTP users.")
    else:
        if not d.get("userlist_file"):
            add("userlist_no_file", "medium",
                "userlist_enable=YES but no userlist_file",
                "The allow/deny list file is not configured.",
                ev("userlist_file"),
                "Set userlist_file=/etc/vsftpd.user_list.")
        if _bool(d, "userlist_deny", True):
            add("userlist_denylist_mode", "info",
                "userlist is in denylist mode (userlist_deny=YES)",
                "Everyone except listed users may log in; an allowlist "
                "(userlist_deny=NO) is safer.",
                ev("userlist_deny"),
                "Prefer userlist_deny=NO with only approved FTP users listed.")

    # --- Hardening misc --------------------------------------------------------
    if _bool(d, "seccomp_sandbox", None) is False:
        add("seccomp_off", "medium", "seccomp_sandbox=NO",
            "The seccomp sandbox limits what a compromised vsftpd process "
            "can do; turning it off removes that protection.",
            ev("seccomp_sandbox"), "Set seccomp_sandbox=YES (default on modern vsftpd).")
    if _bool(d, "hide_ids", False) is False:
        add("hide_ids_off", "low", "hide_ids is off",
            "Listings show real usernames/group names, helping attackers "
            "enumerate accounts.", ev("hide_ids"),
            "Set hide_ids=YES so listings show 'ftp' instead of real owners.")
    for key in ("local_umask", "anon_umask"):
        raw = d.get(key)
        if raw is None:
            if key == "local_umask":
                add("local_umask_unset", "low", "local_umask is not set",
                    "Uploaded file permissions fall back to defaults that "
                    "may be world-readable.", ev(key),
                    "Set local_umask=027 (owner full, group read, others none).")
            continue
        digits = re.sub(r"[^0-7]", "", raw)
        if digits:
            last = int(digits[-1])
            if last in (0, 1):
                add(f"{key}_world_writable", "high",
                    f"{key}={raw} lets others write uploaded files",
                    "A umask ending in 0/1 leaves world-write permission "
                    "on uploads.", ev(key),
                    f"Set {key}=027 or stricter (077).")
            elif last in (2, 3) and key == "anon_umask":
                add("anon_umask_loose", "low", "anon_umask leaves uploads world-readable",
                    "Anonymous uploads should not be world-readable by default.",
                    ev(key), "Set anon_umask=077.")
    fom = d.get("file_open_mode", "")
    if fom and re.sub(r"[^0-7]", "", fom)[-1:] in ("6", "7"):
        add("file_open_mode_writable", "medium",
            "file_open_mode makes uploads world-writable",
            "World-writable uploads can be modified by any local user.",
            ev("file_open_mode"), "Set file_open_mode=0600 (with a matching umask).")
    if _bool(d, "xferlog_enable", None) is not True and not d.get("xferlog_file"):
        add("xferlog_off", "medium", "Transfer logging (xferlog) is not enabled",
            "Without logs you cannot tell who uploaded/downloaded what "
            "after an incident.", ev("xferlog_enable"),
            "Set xferlog_enable=YES and dual_log_enable=YES.")
    elif _bool(d, "dual_log_enable", None) is False:
        add("dual_log_off", "low", "dual_log_enable=NO",
            "You get only one log format; dual logging gives both the "
            "vsftpd log and xferlog.", ev("dual_log_enable"),
            "Set dual_log_enable=YES.")
    if _bool(d, "log_ftp_protocol", False):
        add("log_ftp_protocol_on", "low", "log_ftp_protocol=YES logs all commands",
            "Full protocol logs are useful for debugging but grow fast "
            "and may capture sensitive filenames/arguments.",
            ev("log_ftp_protocol"), "Enable only while debugging.")
    if _bool(d, "session_support", True) is False:
        add("session_support_off", "low", "session_support=NO",
            "Sessions are not recorded in utmp/wtmp, reducing auditability.",
            ev("session_support"), "Set session_support=YES.")
    if _bool(d, "ls_recurse_enable", False):
        add("ls_recurse_on", "medium", "ls_recurse_enable=YES",
            "Recursive listings (ls -R) can be abused for denial-of-service "
            "on large trees.", ev("ls_recurse_enable"),
            "Set ls_recurse_enable=NO.")
    if _bool(d, "ascii_upload_enable", False) or _bool(d, "ascii_download_enable", False):
        add("ascii_mode_on", "low", "ASCII transfer mode is enabled",
            "ASCII mode can corrupt binaries and is rarely needed.",
            ev("ascii_upload_enable") + ", " + ev("ascii_download_enable"),
            "Set ascii_upload_enable=NO and ascii_download_enable=NO.")
    if _bool(d, "download_enable", True) is False:
        add("downloads_disabled", "info", "Downloads are disabled",
            "download_enable=NO makes this an upload-only drop box; "
            "confirm that is intended.", ev("download_enable"),
            "Keep it for drop-box use; otherwise set download_enable=YES.")
    if _bool(d, "lock_upload_files", True) is False:
        add("lock_uploads_off", "low", "lock_upload_files=NO",
            "Partially uploaded files can be read/downloaded mid-transfer.",
            ev("lock_upload_files"), "Set lock_upload_files=YES.")
    if _bool(d, "delete_failed_uploads", False) is False and "delete_failed_uploads" in d:
        add("keep_failed_uploads", "low", "delete_failed_uploads=NO",
            "Failed/partial uploads are left on disk.", ev("delete_failed_uploads"),
            "Set delete_failed_uploads=YES.")
    if _bool(d, "chown_uploads", False):
        add("chown_uploads_on", "low", "chown_uploads=YES",
            "Anonymous/virtual uploads are chowned to chown_username; "
            "confirm that user is not privileged.",
            ev("chown_uploads") + ", " + ev("chown_username"),
            "Use a dedicated unprivileged chown_username, never root.")
        if d.get("chown_username", "").lower() == "root":
            add("chown_username_root", "medium", "chown_username is root",
                "Uploaded files become owned by root.", ev("chown_username"),
                "Set chown_username to a dedicated unprivileged user.")
    if _bool(d, "allow_overwrite", False):
        add("allow_overwrite_on", "info", "AllowOverwrite is on (ProFTPD)",
            "Users can overwrite existing files; normal for many sites, "
            "risky for drop boxes.", ev("allow_overwrite"),
            "Turn AllowOverwrite off for upload-only areas.")
    if "cmds_denied" not in d and "cmds_allowed" not in d:
        add("cmds_not_restricted", "info", "FTP commands are not restricted",
            "cmds_denied/cmds_allowed can disable risky commands such as "
            "SITE CHMOD or DELE for some users.", ev("cmds_denied"),
            "Consider cmds_denied=DELE,RMD,CHMOD where users should not "
            "delete or chmod (test first).")
    if _bool(d, "tcp_wrappers", None) is False:
        add("tcp_wrappers_off", "info", "tcp_wrappers=NO",
            "hosts.allow/hosts.deny restrictions are ignored.",
            ev("tcp_wrappers"), "Use firewall rules and/or tcp_wrappers=YES.")
    for root_key in ("local_root", "anon_root"):
        root = d.get(root_key, "")
        if root in ("/", "/etc", "/var/www", "/var/www/html"):
            add(f"{root_key}_broad", "medium", f"{root_key} points at a broad directory",
                "FTP users land in a directory that may contain web or "
                "system files; uploads there can become web shells.",
                ev(root_key),
                "Point FTP roots at dedicated per-user directories outside "
                "the web root.")

    # --- Syntax / hygiene -------------------------------------------------------
    for key in sorted(BOOL_DIRECTIVES & set(d)):
        v = d[key].strip().lower()
        if v and v not in TRUE_VALUES and v not in FALSE_VALUES:
            add(f"invalid_bool_{key}", "medium",
                f"Invalid boolean value for {key}",
                "vsftpd expects YES/NO; an invalid value may be ignored "
                "or stop the server starting.", ev(key),
                f"Set {key}=YES or {key}=NO.")
    for key in sorted(NUM_DIRECTIVES & set(d)):
        if d[key].strip() and _num(d, key) is None:
            add(f"invalid_num_{key}", "medium",
                f"Invalid numeric value for {key}",
                "This directive needs a number.", ev(key),
                f"Set {key} to a plain number.")
    for key in duplicates:
        add(f"duplicate_{key}", "low", f"Directive {key} is set more than once",
            "Only the last value takes effect, which hides the real "
            "setting from anyone reading the file.", ev(key),
            f"Keep a single {key} line.")
    unknown = sorted(k for k in d if k not in KNOWN_DIRECTIVES)
    if unknown:
        add("unknown_directives", "info", "Unrecognised directives present",
            "These lines were not checked (typos are silently ignored by "
            "some servers, so a misspelled security option does nothing): "
            + ", ".join(unknown[:12]),
            ", ".join(unknown[:12]),
            "Check spelling against the vsftpd.conf / ProFTPD manual.")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_PENALTY[f["severity"]] for f in findings))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    config = {
        "directive_count": len(d),
        "server_type": "proftpd" if proftpd_style else ("vsftpd" if d else "unknown"),
        "anonymous_enable": _bool(d, "anonymous_enable", None),
        "local_enable": _bool(d, "local_enable", None),
        "write_enable": _bool(d, "write_enable", None),
        "chroot_local_user": _bool(d, "chroot_local_user", None),
        "ssl_enable": ssl,
        "force_local_logins_ssl": _bool(d, "force_local_logins_ssl", None),
        "force_local_data_ssl": _bool(d, "force_local_data_ssl", None),
        "listen_port": port,
        "pasv_min_port": pmin,
        "pasv_max_port": pmax,
        "max_clients": mc,
        "max_per_ip": mpi,
        "idle_session_timeout": _num(d, "idle_session_timeout"),
        "data_connection_timeout": _num(d, "data_connection_timeout"),
        "banner_set": bool(banner or d.get("banner_file")),
        "deny_file_set": bool(deny),
        "userlist_enable": _bool(d, "userlist_enable", None),
        "seccomp_sandbox": _bool(d, "seccomp_sandbox", None),
        "hide_ids": _bool(d, "hide_ids", None),
        "local_umask": d.get("local_umask"),
        "xferlog_enable": _bool(d, "xferlog_enable", None),
    }
    return {"name": name, "score": score, "grade": _grade(score),
            "findings": findings, "counts": counts, "config": config}
