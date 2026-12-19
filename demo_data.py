"""Demo FTP configs: good (hardened FTPS), mixed, bad (open anonymous FTP)."""
from checker import audit_text

GOOD = """# Hardened vsftpd with explicit FTPS
listen=YES
listen_port=21
anonymous_enable=NO
local_enable=YES
write_enable=YES
local_umask=027
anon_umask=077
file_open_mode=0600
chroot_local_user=YES
allow_writeable_chroot=NO
hide_ids=YES
seccomp_sandbox=YES
ssl_enable=YES
rsa_cert_file=/etc/ssl/certs/ftp.example.com.crt
rsa_private_key_file=/etc/ssl/private/ftp.example.com.key
force_local_logins_ssl=YES
force_local_data_ssl=YES
force_anon_logins_ssl=YES
force_anon_data_ssl=YES
require_ssl_reuse=YES
ssl_sslv2=NO
ssl_sslv3=NO
ssl_tlsv1=NO
ssl_tlsv1_2=YES
pasv_enable=YES
pasv_min_port=40000
pasv_max_port=40100
port_promiscuous=NO
pasv_promiscuous=NO
max_clients=50
max_per_ip=5
idle_session_timeout=300
data_connection_timeout=120
accept_timeout=60
connect_timeout=60
max_login_fails=3
delay_failed_login=3
ftpd_banner=Authorized use only. All activity is logged.
deny_file={.env,.git,*.pem,*.key,*.sql}
hide_file={.env,.git}
userlist_enable=YES
userlist_deny=NO
userlist_file=/etc/vsftpd.user_list
xferlog_enable=YES
dual_log_enable=YES
session_support=YES
check_shell=YES
guest_enable=NO
ls_recurse_enable=NO
ascii_upload_enable=NO
ascii_download_enable=NO
lock_upload_files=YES
delete_failed_uploads=YES
download_enable=YES
tcp_wrappers=YES
nopriv_user=ftpsecure
cmds_denied=CHMOD
local_max_rate=1048576
"""

MIXED = """# Typical small-server vsftpd: no TLS, some limits
listen=YES
anonymous_enable=NO
local_enable=YES
write_enable=YES
local_umask=022
chroot_local_user=YES
allow_writeable_chroot=YES
ssl_enable=NO
pasv_enable=YES
pasv_min_port=30000
pasv_max_port=31000
max_clients=100
max_per_ip=10
idle_session_timeout=900
data_connection_timeout=300
accept_timeout=60
connect_timeout=60
max_login_fails=5
delay_failed_login=2
hide_ids=YES
deny_file={.env,.git,*.pem}
cmds_denied=CHMOD
xferlog_enable=YES
ftpd_banner=Welcome to our FTP server
userlist_enable=YES
userlist_deny=YES
userlist_file=/etc/vsftpd.user_list
"""

BAD = """# Wide-open anonymous FTP, plain text, no limits
listen=YES
anonymous_enable=YES
anon_upload_enable=YES
anon_mkdir_write_enable=YES
anon_other_write_enable=YES
anon_world_readable_only=NO
local_enable=YES
write_enable=YES
local_umask=000
anon_umask=000
file_open_mode=0777
chroot_local_user=NO
ssl_enable=NO
ssl_sslv3=YES
pasv_promiscuous=YES
port_promiscuous=YES
max_clients=0
max_per_ip=0
idle_session_timeout=0
data_connection_timeout=0
max_login_fails=20
delay_failed_login=0
ftpd_banner=vsftpd 3.0.5 ready
xferlog_enable=NO
seccomp_sandbox=NO
hide_ids=NO
ls_recurse_enable=YES
guest_enable=YES
virtual_use_local_privs=YES
local_root=/var/www/html
"""

DEMO_CONFIGS = {
    "good": {"name": "Demo: hardened FTPS (good)", "text": GOOD},
    "mixed": {"name": "Demo: plain FTP, some limits (mixed)", "text": MIXED},
    "bad": {"name": "Demo: open anonymous FTP (bad)", "text": BAD},
}


def run_demo(key):
    demo = DEMO_CONFIGS.get(key)
    if demo is None:
        return None
    result = audit_text(demo["text"], demo["name"])
    result["demo_key"] = key
    return result
