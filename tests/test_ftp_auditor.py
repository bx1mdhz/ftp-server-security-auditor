"""Tests for the FTP Server Security Auditor (offline, no network)."""
import io
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cli
import db as dbmod
from app import create_app
from checker import audit_text, parse_config
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown

GOOD = DEMO_CONFIGS["good"]["text"]


def ids(result):
    return {f["id"] for f in result["findings"]}


def audit(text):
    return audit_text(text, "test")


def variant(old, new):
    assert old in GOOD
    return audit(GOOD.replace(old, new))


# --- demos -------------------------------------------------------------------
def test_demo_good_scores_high():
    r = run_demo("good")
    assert r["score"] >= 95 and r["grade"] == "A"
    assert not [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]


def test_demo_mixed_is_middle():
    r = run_demo("mixed")
    assert 40 <= r["score"] <= 85
    assert "plaintext_ftp" in ids(r)


def test_demo_bad_scores_low():
    r = run_demo("bad")
    assert r["score"] <= 20 and r["grade"] == "F"
    assert r["counts"].get("critical", 0) >= 3


def test_demo_ordering():
    assert run_demo("good")["score"] > run_demo("mixed")["score"] > run_demo("bad")["score"]


def test_unknown_demo_is_none():
    assert run_demo("nope") is None


@pytest.mark.parametrize("key", ["good", "mixed", "bad"])
def test_demo_shape(key):
    r = run_demo(key)
    assert r["demo_key"] == key
    assert 0 <= r["score"] <= 100
    assert r["grade"] in "ABCDF"
    for f in r["findings"]:
        assert set(f) == {"id", "severity", "title", "why", "evidence", "fix"}
        assert f["severity"] in ("critical", "high", "medium", "low", "info")
        assert f["fix"] and f["why"] and f["title"]


# --- parser ------------------------------------------------------------------
def test_parse_vsftpd():
    d, dup, pro = parse_config("anonymous_enable=NO\nlocal_enable=YES\n")
    assert d == {"anonymous_enable": "NO", "local_enable": "YES"}
    assert dup == [] and pro is False


def test_parse_comments_and_blanks():
    d, _, _ = parse_config("# comment\n; comment\n\nlocal_enable=YES # inline\n")
    assert d == {"local_enable": "YES"}


def test_parse_duplicate_last_wins():
    d, dup, _ = parse_config("max_clients=10\nmax_clients=50\n")
    assert d["max_clients"] == "50" and dup == ["max_clients"]


def test_parse_proftpd_style():
    d, _, pro = parse_config("ServerName ftp\nDefaultRoot ~\nMaxClients 30\n")
    assert pro is True
    assert d["chroot_local_user"] == "YES"
    assert d["max_clients"] == "30"


def test_parse_proftpd_anonymous_block():
    d, _, pro = parse_config("<Anonymous ~ftp>\n  User ftp\n</Anonymous>\n")
    assert d["anonymous_enable"] == "YES" and pro is True


def test_parse_passive_ports():
    d, _, _ = parse_config("PassivePorts 40000 40100\n")
    assert d["pasv_min_port"] == "40000" and d["pasv_max_port"] == "40100"


def test_parse_tls_required_on():
    d, _, _ = parse_config("TLSRequired on\n")
    assert d["force_local_logins_ssl"] == "YES"
    assert d["force_local_data_ssl"] == "YES"


def test_parse_tls_required_auth():
    d, _, _ = parse_config("TLSRequired auth\n")
    assert d["force_local_logins_ssl"] == "YES"
    assert d["force_local_data_ssl"] == "NO"


def test_parse_quoted_banner():
    d, _, _ = parse_config('ftpd_banner="Authorized use only"\n')
    assert d["ftpd_banner"] == "Authorized use only"


def test_empty_and_none():
    assert "no_directives" in ids(audit(""))
    assert "no_directives" in ids(audit(None))
    assert "no_directives" in ids(audit("# only comments\n"))


def test_non_string_raises():
    with pytest.raises(TypeError):
        audit_text(123)


# --- encryption ----------------------------------------------------------------
def test_plaintext_when_ssl_off():
    assert "plaintext_ftp" in ids(variant("ssl_enable=YES", "ssl_enable=NO"))


def test_plaintext_when_ssl_missing():
    assert "plaintext_ftp" in ids(audit("local_enable=YES\n"))


def test_no_plaintext_when_ssl_on():
    assert "plaintext_ftp" not in ids(audit(GOOD))


@pytest.mark.parametrize("old,new,fid", [
    ("force_local_logins_ssl=YES", "force_local_logins_ssl=NO", "force_logins_ssl_off"),
    ("force_local_data_ssl=YES", "force_local_data_ssl=NO", "force_data_ssl_off"),
    ("require_ssl_reuse=YES", "require_ssl_reuse=NO", "ssl_reuse_not_required"),
    ("ssl_sslv2=NO", "ssl_sslv2=YES", "weak_protocol_ssl_sslv2"),
    ("ssl_sslv3=NO", "ssl_sslv3=YES", "weak_protocol_ssl_sslv3"),
    ("ssl_tlsv1=NO", "ssl_tlsv1=YES", "weak_tls_version"),
])
def test_tls_variants(old, new, fid):
    assert fid in ids(variant(old, new))


def test_ssl_cert_missing():
    r = variant("rsa_cert_file=/etc/ssl/certs/ftp.example.com.crt\n", "")
    assert "ssl_cert_missing" in ids(r)


def test_ssl_key_in_tmp():
    r = variant("rsa_private_key_file=/etc/ssl/private/ftp.example.com.key",
                "rsa_private_key_file=/tmp/ftp.key")
    assert any(i.startswith("ssl_private_key") for i in ids(r))


def test_weak_ciphers():
    assert "weak_ciphers" in ids(audit(GOOD + "ssl_ciphers=ALL:!aNULL:RC4\n"))


def test_implicit_ftps_info():
    assert "implicit_ftps" in ids(audit(GOOD + "implicit_ssl=YES\n"))


# --- anonymous -----------------------------------------------------------------
def test_anonymous_enabled_critical():
    r = variant("anonymous_enable=NO", "anonymous_enable=YES")
    f = [x for x in r["findings"] if x["id"] == "anonymous_enabled"][0]
    assert f["severity"] == "critical"


def test_anonymous_missing_is_high_default():
    r = variant("anonymous_enable=NO\n", "")
    assert "anonymous_default" in ids(r)


@pytest.mark.parametrize("key", ["anon_upload_enable", "anon_mkdir_write_enable",
                                 "anon_other_write_enable"])
def test_anon_write_critical(key):
    r = audit(f"anonymous_enable=YES\n{key}=YES\n")
    f = [x for x in r["findings"] if x["id"] == key][0]
    assert f["severity"] == "critical"


def test_anon_world_readable_off():
    r = audit("anonymous_enable=YES\nanon_world_readable_only=NO\n")
    assert "anon_world_readable_off" in ids(r)


def test_anon_plus_write():
    assert "anon_plus_write" in ids(audit("anonymous_enable=YES\nwrite_enable=YES\n"))


def test_anon_rate_unlimited():
    assert "anon_rate_unlimited" in ids(audit("anonymous_enable=YES\n"))
    assert "anon_rate_unlimited" not in ids(
        audit("anonymous_enable=YES\nanon_max_rate=100000\n"))


# --- users / chroot --------------------------------------------------------------
@pytest.mark.parametrize("old,new,fid", [
    ("chroot_local_user=YES", "chroot_local_user=NO", "chroot_off"),
    ("allow_writeable_chroot=NO", "allow_writeable_chroot=YES", "writeable_chroot"),
    ("guest_enable=NO", "guest_enable=YES", "guest_enabled"),
    ("check_shell=YES", "check_shell=NO", "check_shell_off"),
    ("nopriv_user=ftpsecure", "nopriv_user=root", "nopriv_user_root"),
])
def test_user_variants(old, new, fid):
    assert fid in ids(variant(old, new))


def test_chroot_missing_flagged():
    assert "chroot_off" in ids(audit("local_enable=YES\nanonymous_enable=NO\n"))


def test_virtual_local_privs():
    assert "virtual_local_privs" in ids(audit(GOOD + "virtual_use_local_privs=YES\n"))


def test_root_login_proftpd():
    assert "root_login" in ids(audit("RootLogin on\nDefaultRoot ~\n"))


def test_run_as_launching_user():
    assert "run_as_launching_user" in ids(audit(GOOD + "run_as_launching_user=YES\n"))


def test_no_login_method():
    r = audit("anonymous_enable=NO\nlocal_enable=NO\n")
    assert "no_login_method" in ids(r)


def test_write_enabled_is_info():
    f = [x for x in audit(GOOD)["findings"] if x["id"] == "write_enabled"][0]
    assert f["severity"] == "info"


# --- passive ports -----------------------------------------------------------------
@pytest.mark.parametrize("text,fid", [
    ("pasv_enable=NO\n", "pasv_disabled"),
    ("local_enable=YES\n", "pasv_range_unset"),
    ("pasv_min_port=40100\npasv_max_port=40000\n", "pasv_range_invalid"),
    ("pasv_min_port=20\npasv_max_port=100\n", "pasv_privileged_ports"),
    ("pasv_min_port=40000\npasv_max_port=70000\n", "pasv_range_out_of_bounds"),
    ("pasv_min_port=40000\npasv_max_port=40005\n", "pasv_range_too_small"),
    ("pasv_min_port=40000\npasv_max_port=45000\n", "pasv_range_too_wide"),
    ("port_promiscuous=YES\n", "port_promiscuous"),
    ("pasv_promiscuous=YES\n", "pasv_promiscuous"),
    ("listen_port=2121\n", "nonstandard_port"),
    ("listen_port=99999\n", "listen_port_invalid"),
])
def test_pasv_and_port_findings(text, fid):
    assert fid in ids(audit(text))


def test_good_pasv_range_clean():
    got = ids(audit(GOOD))
    assert not [i for i in got if i.startswith("pasv_range")]


# --- limits / timeouts ---------------------------------------------------------------
@pytest.mark.parametrize("text,fid", [
    ("max_clients=0\n", "max_clients_unlimited"),
    ("max_clients=1000\n", "max_clients_high"),
    ("max_per_ip=0\n", "max_per_ip_unlimited"),
    ("max_per_ip=50\n", "max_per_ip_high"),
    ("idle_session_timeout=0\n", "idle_session_timeout_unset"),
    ("idle_session_timeout=7200\n", "idle_session_timeout_long"),
    ("data_connection_timeout=0\n", "data_connection_timeout_unset"),
    ("data_connection_timeout=7200\n", "data_connection_timeout_long"),
    ("local_enable=YES\n", "accept_timeout_unset"),
    ("local_enable=YES\n", "connect_timeout_unset"),
    ("local_enable=YES\n", "max_login_fails_unset"),
    ("max_login_fails=10\n", "max_login_fails_high"),
    ("delay_failed_login=0\n", "delay_failed_login_off"),
])
def test_limit_findings(text, fid):
    assert fid in ids(audit(text))


# --- banner / deny / userlist ------------------------------------------------------------
def test_banner_missing():
    assert "banner_missing" in ids(audit("local_enable=YES\n"))


@pytest.mark.parametrize("banner", ["vsftpd ready", "ProFTPD 1.3.8 Server",
                                    "Welcome version 2.0.1"])
def test_banner_reveals_version(banner):
    assert "banner_reveals_version" in ids(audit(f"ftpd_banner={banner}\n"))


def test_banner_generic_ok():
    got = ids(audit(GOOD))
    assert "banner_missing" not in got and "banner_reveals_version" not in got


def test_deny_file_missing_and_weak():
    assert "deny_file_missing" in ids(audit("local_enable=YES\n"))
    assert "deny_file_weak" in ids(audit("deny_file={*.tmp}\n"))
    assert "deny_file_weak" not in ids(audit("deny_file={.env,.git}\n"))


def test_userlist_disabled():
    assert "userlist_disabled" in ids(audit("local_enable=YES\n"))


def test_userlist_no_file():
    assert "userlist_no_file" in ids(audit("userlist_enable=YES\n"))


def test_userlist_denylist_info():
    r = variant("userlist_deny=NO", "userlist_deny=YES")
    assert "userlist_denylist_mode" in ids(r)


def test_force_dot_files():
    assert "force_dot_files" in ids(audit(GOOD + "force_dot_files=YES\n"))


# --- hardening misc -----------------------------------------------------------------------
@pytest.mark.parametrize("old,new,fid", [
    ("seccomp_sandbox=YES", "seccomp_sandbox=NO", "seccomp_off"),
    ("hide_ids=YES", "hide_ids=NO", "hide_ids_off"),
    ("local_umask=027", "local_umask=000", "local_umask_world_writable"),
    ("file_open_mode=0600", "file_open_mode=0777", "file_open_mode_writable"),
    ("xferlog_enable=YES", "xferlog_enable=NO", "xferlog_off"),
    ("dual_log_enable=YES", "dual_log_enable=NO", "dual_log_off"),
    ("ls_recurse_enable=NO", "ls_recurse_enable=YES", "ls_recurse_on"),
    ("ascii_upload_enable=NO", "ascii_upload_enable=YES", "ascii_mode_on"),
    ("lock_upload_files=YES", "lock_upload_files=NO", "lock_uploads_off"),
    ("delete_failed_uploads=YES", "delete_failed_uploads=NO", "keep_failed_uploads"),
    ("download_enable=YES", "download_enable=NO", "downloads_disabled"),
    ("session_support=YES", "session_support=NO", "session_support_off"),
])
def test_hardening_variants(old, new, fid):
    assert fid in ids(variant(old, new))


def test_local_umask_unset():
    assert "local_umask_unset" in ids(variant("local_umask=027\n", ""))


def test_anon_umask_loose():
    assert "anon_umask_loose" in ids(audit("anon_umask=022\n"))


def test_log_ftp_protocol():
    assert "log_ftp_protocol_on" in ids(audit(GOOD + "log_ftp_protocol=YES\n"))


def test_chown_root():
    r = audit(GOOD + "chown_uploads=YES\nchown_username=root\n")
    assert "chown_uploads_on" in ids(r) and "chown_username_root" in ids(r)


def test_broad_local_root():
    assert "local_root_broad" in ids(audit("local_root=/var/www/html\n"))


def test_cmds_not_restricted():
    assert "cmds_not_restricted" in ids(audit("local_enable=YES\n"))
    assert "cmds_not_restricted" not in ids(audit(GOOD))


# --- hygiene / scoring ---------------------------------------------------------------------
def test_invalid_bool():
    assert "invalid_bool_anonymous_enable" in ids(audit("anonymous_enable=MAYBE\n"))


def test_invalid_num():
    assert "invalid_num_max_clients" in ids(audit("max_clients=many\n"))


def test_duplicate_directive_finding():
    assert "duplicate_max_clients" in ids(audit("max_clients=10\nmax_clients=20\n"))


def test_unknown_directive_info():
    r = audit(GOOD + "anonymouse_enable=NO\n")
    assert "unknown_directives" in ids(r)


def test_score_floor_and_grade():
    r = run_demo("bad")
    assert r["score"] == 0 and r["grade"] == "F"


@pytest.mark.parametrize("text,grade", [
    (GOOD, "A"),
])
def test_grades(text, grade):
    assert audit(text)["grade"] == grade


def test_findings_sorted_by_severity():
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sev = [order[f["severity"]] for f in run_demo("bad")["findings"]]
    assert sev == sorted(sev)


def test_config_summary_fields():
    cfg = audit(GOOD)["config"]
    assert cfg["server_type"] == "vsftpd"
    assert cfg["anonymous_enable"] is False
    assert cfg["ssl_enable"] is True
    assert cfg["pasv_min_port"] == 40000 and cfg["pasv_max_port"] == 40100
    assert cfg["max_clients"] == 50 and cfg["banner_set"] is True


def test_proftpd_server_type():
    cfg = audit("ServerName x\nDefaultRoot ~\nTLSEngine on\n")["config"]
    assert cfg["server_type"] == "proftpd"
    assert cfg["ssl_enable"] is True and cfg["chroot_local_user"] is True


def test_raw_config_not_in_result():
    secret = "ftpd_banner=secret-banner-text-xyz\nlocal_enable=YES\n"
    assert "secret-banner-text-xyz" not in str(audit(secret))


# --- db / report ------------------------------------------------------------------------------
def test_db_roundtrip(tmp_path):
    path = str(tmp_path / "t.db")
    with dbmod.init_db(path) as c:
        aid = dbmod.save_audit(c, run_demo("mixed"))
        rows = dbmod.list_audits(c)
        got = dbmod.get_audit(c, aid)
    assert rows[0]["id"] == aid
    assert got["score"] == run_demo("mixed")["score"]
    assert got["findings"] and got["counts"]
    assert dbmod.get_audit(dbmod.init_db(path), 9999) is None


def test_markdown_report():
    md = to_markdown(run_demo("bad"))
    assert "# FTP Server Security Audit" in md
    assert "anonymous_enabled" in md
    assert "BY: KADIM Mohamed" in md
    assert "no FTP server was" in md


def test_markdown_no_findings():
    md = to_markdown({"name": "x", "score": 100, "grade": "A",
                      "findings": [], "config": {}})
    assert "No findings" in md


# --- CLI -----------------------------------------------------------------------------------------
def test_cli_list_demos(capsys):
    assert cli.main(["--list-demos"]) == 0
    out = capsys.readouterr().out
    assert "good" in out and "mixed" in out and "bad" in out


def test_cli_demo_no_save(capsys):
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    assert "100/100" in capsys.readouterr().out or "/100" in capsys.readouterr().out


def test_cli_file_and_out(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "DB", str(tmp_path / "cli.db"))
    cfg = tmp_path / "vsftpd.conf"
    cfg.write_text(GOOD)
    out = tmp_path / "report.md"
    assert cli.main(["--file", str(cfg), "--out", str(out)]) == 0
    assert "FTP Server Security Audit" in out.read_text()
    assert cli.main(["--list"]) == 0
    assert "My FTP config" in capsys.readouterr().out


def test_cli_no_args():
    assert cli.main([]) == 2


# --- Flask app --------------------------------------------------------------------------------------
@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path / "app.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_app_index(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"FTP Server Security Auditor" in r.data
    assert b"KADIM Mohamed" in r.data


def test_app_demo_flow(client):
    r = client.post("/audit", data={"demo": "bad"})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert page.status_code == 200
    assert b"Grade F" in page.data
    md = client.get(r.headers["Location"] + ".md")
    assert md.status_code == 200 and b"FTP Server Security Audit" in md.data


def test_app_paste_flow(client):
    r = client.post("/audit", data={"name": "Mine", "input": GOOD})
    assert r.status_code == 302
    assert b"Grade A" in client.get(r.headers["Location"]).data


def test_app_upload_flow(client):
    data = {"name": "Up", "input": "",
            "file": (io.BytesIO(b"anonymous_enable=YES\n"), "vsftpd.conf")}
    r = client.post("/audit", data=data, content_type="multipart/form-data")
    assert r.status_code == 302
    assert b"Anonymous" in client.get(r.headers["Location"]).data


def test_app_unknown_demo_404(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404


def test_app_missing_audit_404(client):
    assert client.get("/audit/9999").status_code == 404
    assert client.get("/audit/9999.md").status_code == 404


def test_app_history_listed(client):
    client.post("/audit", data={"demo": "good"})
    assert b"hardened FTPS" in client.get("/").data
