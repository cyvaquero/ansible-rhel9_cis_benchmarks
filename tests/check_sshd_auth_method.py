#!/usr/bin/env python3
"""Checks files/sshd_auth_method.py against sample sshd log text. Needs no managed host."""
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sshd_auth_method", os.path.join(HERE, "..", "files", "sshd_auth_method.py"))
sam = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sam)

failures = []


def check(name, got, want):
    if got != want:
        failures.append("%s: got %r, want %r" % (name, got, want))


CONN = "192.0.2.10 50022 192.0.2.20 22"
LOG = (
    "Dec 01 10:00:00 host sshd[100]: Accepted publickey for alice from 192.0.2.10 port 50011 ssh2: RSA SHA256:x\n"
    "Dec 01 10:00:05 host sshd[101]: Accepted gssapi-with-mic for bob from 192.0.2.10 port 50022 ssh2\n"
    "Dec 01 10:00:09 host sshd[102]: Accepted password for carol from 192.0.2.11 port 50033 ssh2\n"
)

check("gssapi match", sam.method(CONN, LOG), "gssapi")
check("journal -o cat form", sam.method(CONN, "Accepted gssapi-keyex for bob from 192.0.2.10 port 50022 ssh2\n"), "gssapi")
check("other method", sam.method("192.0.2.11 50033 192.0.2.20 22", LOG), "other")
check("same address, other port", sam.method("192.0.2.10 50011 192.0.2.20 22", LOG), "other")
check("port with no line", sam.method("192.0.2.10 50099 192.0.2.20 22", LOG), "unknown")
check("address with no line", sam.method("192.0.2.99 50022 192.0.2.20 22", LOG), "unknown")
check("port is not a prefix match", sam.method("192.0.2.10 5002 192.0.2.20 22", LOG), "unknown")
check("empty log", sam.method(CONN, ""), "unknown")
check("not an SSH connection", sam.method("", LOG), "unknown")
check("no port", sam.method("192.0.2.10", LOG), "unknown")
check("last match wins", sam.method(CONN, LOG + "Accepted publickey for dave from 192.0.2.10 port 50022 ssh2\n"), "other")
check("ipv6", sam.method("2001:db8::1 40000 2001:db8::2 22", "Accepted gssapi-with-mic for bob from 2001:db8::1 port 40000 ssh2\n"), "gssapi")
check("sshd-session secure form", sam.method(CONN, "Dec 01 10:00:05 host sshd-session[103]: Accepted gssapi-with-mic for bob from 192.0.2.10 port 50022 ssh2\n"), "gssapi")
check("failed attempt is not accepted", sam.method(CONN, "Failed gssapi-with-mic for bob from 192.0.2.10 port 50022 ssh2\n"), "unknown")

# The 5.1.12 read must take login lines from the journal under both identifiers: OpenSSH 9.8
# and later (RHEL 9.8 on) log them as sshd-session.
with open(os.path.join(HERE, "..", "tasks", "section-5", "level-1.yml")) as fh:
    tasks = fh.read()
jline = [ln for ln in tasks.splitlines() if "journalctl" in ln and "Accepted" in ln]
check("one journal read", len(jline), 1)
for ident in ("-t sshd ", "-t sshd-session "):
    check("journal read names %s" % ident.strip(), bool(jline) and ident in jline[0] + " ", True)

if failures:
    print("\n".join(failures))
    raise SystemExit(1)
print("sshd_auth_method: all checks passed")
