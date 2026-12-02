#!/usr/bin/env python3
"""Checks files/logfile_scan.py against a sample /var/log tree. Needs no managed host."""
import importlib.util
import os
import re
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("logfile_scan", os.path.join(HERE, "..", "files", "logfile_scan.py"))
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)

failures = []


def check(name, got, want):
    if got != want:
        failures.append("%s: got %r, want %r" % (name, got, want))


ME = os.getuid()
SVC, USER, ORPHAN = 995, 1000, 4242
ACCOUNTS = {ME: ("root", "/bin/sh", 0), SVC: ("sssd", "/sbin/nologin", 995), USER: ("alice", "/bin/bash", 1000)}
GROUPS = {os.getgid(): "root", 5: "utmp", 6: "adm", 7: "other", 995: "sssd"}


def getpwuid(uid):
    if uid not in ACCOUNTS:
        raise KeyError(uid)
    n, sh, gid = ACCOUNTS[uid]
    return types.SimpleNamespace(pw_name=n, pw_shell=sh, pw_gid=gid)


def getgrgid(gid):
    if gid not in GROUPS:
        raise KeyError(gid)
    return types.SimpleNamespace(gr_name=GROUPS[gid])


scan.pwd = types.SimpleNamespace(getpwuid=getpwuid)
scan.grp = types.SimpleNamespace(getgrgid=getgrgid)
scan.shells = lambda: {"/bin/sh", "/bin/bash"}

root = tempfile.mkdtemp()
scan.ROOT = root
# Files named svc-* report the service account, user-* a login user, orphan-* an unknown uid,
# and the group is taken from a gidN part of the name, since the sample cannot chown.
real_lstat = os.lstat


def fake_lstat(path, *a, **k):
    st = real_lstat(path, *a, **k)
    name = os.path.basename(path)
    uid = {"svc": SVC, "user": USER, "orphan": ORPHAN}.get(name.split("-")[0], st.st_uid)
    gid = st.st_gid
    m = re.search(r"gid(\d+)", name)
    if m:
        gid = int(m.group(1))
    return types.SimpleNamespace(st_mode=st.st_mode, st_uid=uid, st_gid=gid)


scan.os = types.SimpleNamespace(**{n: getattr(os, n) for n in dir(os) if not n.startswith("__")})
scan.os.lstat = fake_lstat
scan.os.walk = os.walk


def make(rel, mode):
    p = os.path.join(root, "var/log", rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write("x\n")
    os.chmod(p, mode)


FILES = {
    "messages": 0o600, "secure": 0o600, "boot.log": 0o644, "rhsm/rhsm.log": 0o644,       # general
    "wtmp": 0o664, "btmp": 0o666, "lastlog": 0o664, "btmp-1.gid5": 0o660,                 # login
    "dnf.log": 0o644, "hawkey.log": 0o644, "apt/history.log": 0o666,                      # package
    "journal/abc/system.journal": 0o640, "journal/abc/user-1.journal": 0o644,             # journal
    "cloud-init.log": 0o644, "localmessages": 0o666,                                      # cloud
    "svc-sssd.log": 0o640, "svc-gdm.log": 0o666, "orphan-x.log": 0o640,                  # service
    "user-app.log": 0o644, "odd.gid7.log": 0o640, "adm.gid6.log": 0o640,                  # general, odd owner or group
    "audit/audit.log": 0o644,                                                             # never read here
}
for rel, mode in FILES.items():
    make(rel, mode)
os.symlink(os.path.join(root, "var/log/messages"), os.path.join(root, "var/log/messages-link"))
os.chmod(os.path.join(root, "var/log/messages"), 0o600)

EXPECT = {
    "general": {"owners": ["root", "syslog"], "groups": ["root", "adm"], "forbidden_bits": "0137"},
    "login": {"owners": ["root"], "groups": ["root", "utmp"], "forbidden_bits": "0113"},
    "journal": {"owners": ["root"], "groups": ["root", "systemd-journal"], "forbidden_bits": "0137"},
    "package": {"owners": ["root"], "groups": ["root", "adm"], "forbidden_bits": "0133"},
    "cloud": {"owners": ["root", "syslog"], "groups": ["root", "adm"], "forbidden_bits": "0133"},
    "service": {"owners": ["root", "syslog"], "groups": ["root", "adm"], "forbidden_bits": "0137"},
}
SITE = {"general": {"mode": "0640", "group": "root"}, "login": {"mode": "0664", "group": "utmp"},
        "journal": {"mode": "0640", "group": "systemd-journal"}, "package": {"mode": "0644", "group": "root"},
        "cloud": {"mode": "0644", "group": "root"}, "service": {"mode": "0640"}}
PATTERNS = {"login": ["wtmp*", "btmp*", "lastlog*"], "journal": ["*.journal", "*.journal~"],
            "package": ["apt/*", "dnf.*", "dnf5.log", "hawkey.log*", "zypp/*", "zypper.log*", "yum.log*"],
            "cloud": ["cloud-init.log*", "localmessages*", "waagent.log*"]}
p = "/var/log/"


def run(site=SITE, patterns=PATTERNS, skip=("audit",)):
    scan.os.walk = os.walk
    return scan.scan({"expect": EXPECT, "site": site, "patterns": patterns, "skip_dirs": list(skip)})


r = run()
fixes = {f["path"][len(p):]: f for f in r["fixes"]}
viol = {v["path"][len(p):]: v for v in r["violations"]}
check("classes", r["classes"], {"general": 7, "login": 4, "package": 3, "journal": 2, "cloud": 2, "service": 3})
check("audit logs skipped", "audit/audit.log" in fixes or "audit/audit.log" in viol, False)
check("link skipped", "messages-link" in fixes, False)
check("stricter file not loosened", "messages" in fixes or "secure" in fixes, False)
check("general 0644 tightened", fixes["boot.log"]["mode"], "0640")
check("general 0644 in rhsm", fixes["rhsm/rhsm.log"]["mode"], "0640")
check("login 0666 loses other write", fixes["btmp"]["mode"], "0664")
check("login 0660 untouched", "btmp-1.gid5" in fixes, False)
check("package 0666", fixes["apt/history.log"]["mode"], "0644")
check("package 0644 untouched", "dnf.log" in fixes, False)
check("journal 0644 tightened", fixes["journal/abc/user-1.journal"]["mode"], "0640")
check("cloud 0666", fixes["localmessages"]["mode"], "0644")
check("service 0666 tightened, no owner or group", fixes["svc-gdm.log"], {"path": p + "svc-gdm.log", "mode": "0640"})
check("service 0640 untouched", "svc-sssd.log" in fixes, False)
check("orphan uid is a service file", "orphan-x.log" in fixes, False)
check("service file is not a violation", "svc-sssd.log" in viol, False)
check("login user's file: owner violation, not fixed", viol["user-app.log"]["reasons"], ["mode 0644", "owner alice"])
check("login user's file mode stripped, owner untouched", fixes["user-app.log"], {"path": p + "user-app.log", "mode": "0640"})
check("group not allowed on a general root file", viol["odd.gid7.log"]["reasons"], ["group other"])
check("group fixed", fixes["odd.gid7.log"]["group"], "root")
check("allowed group untouched", "adm.gid6.log" in fixes or "adm.gid6.log" in viol, False)
check("no violation on wtmp", "wtmp" in viol, False)

# A weaker site mode still leaves the benchmark violation, and a stricter one tightens.
weak = dict(SITE, general={"mode": "0644", "group": "root"})
r = run(weak)
check("weak mode: no fix", "boot.log" in {f["path"][len(p):] for f in r["fixes"]}, False)
check("weak mode: violation stays", "boot.log" in {v["path"][len(p):] for v in r["violations"]}, True)
strict = dict(SITE, general={"mode": "0600", "group": "root"})
r = run(strict)
check("strict mode tightens 0640", {f["path"][len(p):]: f["mode"] for f in r["fixes"]}["adm.gid6.log"], "0600")

# The patterns, the skipped directories and the general owners come from the caller.
r = run(patterns=dict(PATTERNS, login=["nothing*"]))
check("login pattern from the caller", r["classes"].get("login", 0), 0)
r = run(skip=())
check("skip list from the caller", "audit/audit.log" in {v["path"][len(p):] for v in r["violations"]}
      or "audit/audit.log" in {f["path"][len(p):] for f in r["fixes"]}, True)
other = dict(EXPECT, general=dict(EXPECT["general"], owners=["root", "syslog", "alice"]))
scan_params = {"expect": other, "site": SITE, "patterns": PATTERNS, "skip_dirs": ["audit"]}
rr = scan.scan(scan_params)
check("owner list from the caller", [v["reasons"] for v in rr["violations"] if v["path"].endswith("user-app.log")], [["mode 0644"]])

if failures:
    print("\n".join(failures))
    print("%d failure(s)" % len(failures))
    sys.exit(1)
print("logfile_scan: all checks passed")
