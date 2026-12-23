"""Identify one local IMAP message. Only hashes and local scanner symbols leave Dovecot."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

CONTAINER = "mail-dovecot-production-stage"
FOLDERS = {"Spam", "Phishing", "INBOX", "Indesejados", "Spam.Hide",
           "Indesejados.Hide", "Trash.Hide", "Phishing.Hide"}
READ = """
import sys,json,hashlib
from pathlib import Path
sys.path.insert(0, '/etc/dovecot/learning')
account,folder,fid,fresh=sys.argv[1:]
local,domain=account.split('@')
m=Path('/var/mail/vhosts')/domain/local/'Maildir'
if folder!='INBOX':
    m=m/('.'+folder)
paths=[p for sub in ('cur','new') for p in (m/sub).iterdir()
       if p.name.split(':2,')[0]==fid and p.is_file() and not p.is_symlink()]
if len(paths)!=1 or paths[0].stat().st_size>16777216:
    raise ValueError('message not available')
data=paths[0].read_bytes()
out=dict(digest=hashlib.sha384(data.replace(b'\\r\\n',b'\\n')).hexdigest())
if fresh=='yes':
    import review
    scan=review.scan(data)
    if scan.get('is_skipped') is not False or not scan.get('symbols') or scan.get('error'):
        raise RuntimeError('scanner unavailable')
    out.update(symbols=list(scan['symbols']),fresh=True)
print(json.dumps(out))
"""


def select(args):
    if len(args) not in (4, 5):
        raise ValueError("expected reserve|test|feedback account folder uid [label]")
    mode, account, folder, uid = args[:4]
    if mode not in ("reserve", "test", "feedback") or folder not in FOLDERS:
        raise ValueError("unknown action or folder")
    if not re.fullmatch(r"[\w.+-]+@[\w.-]+", account) or any(
            part in (".", "..") for part in account.split("@")) or not re.fullmatch(r"[1-9]\d*", uid):
        raise ValueError("invalid mailbox or uid")
    if (mode == "feedback") != (len(args) == 5):
        raise ValueError("missing or unexpected manual label")
    lookup = ["docker", "exec", CONTAINER, "doveadm", "-f", "json", "fetch",
              "-u", account, "uid storageid", "mailbox", folder, "uid", uid]
    rows = json.loads(subprocess.check_output(lookup, timeout=15))
    if len(rows) != 1 or str(rows[0]["uid"]) != uid:
        raise ValueError("UID not found")
    msg = json.loads(subprocess.check_output([
        "docker", "exec", "-u", "5000:5000", CONTAINER, "python3", "-B", "-c",
        READ, account, folder, rows[0]["storageid"], "yes" if mode == "test" else "no"
    ], timeout=75))
    if json.loads(subprocess.check_output(lookup, timeout=15)) != rows:
        raise ValueError("message changed during selection")
    msg.update(account=hashlib.sha256(account.lower().encode()).hexdigest(), folder=folder,
               reserve=mode == "reserve", feedback=args[4] if mode == "feedback" else None)
    return msg


if __name__ == "__main__":
    os.umask(0o077)
    print(json.dumps(select(sys.argv[1:])))
