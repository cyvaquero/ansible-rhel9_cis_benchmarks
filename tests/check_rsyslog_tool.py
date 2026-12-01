#!/usr/bin/env python3
"""Checks files/rsyslog_tool.py against sample rsyslog trees. Needs no managed host."""
import importlib.util
import json
import os
import stat
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rsyslog_tool", os.path.join(HERE, "..", "files", "rsyslog_tool.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

failures = []
import grp
import pwd
OWNER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name


def check(name, got, want):
    if got != want:
        failures.append("%s: got %r, want %r" % (name, got, want))


CONF = """# comment
module(load="imuxsock" SysSock.Use="off")
module(load="imjournal" StateFile="imjournal.state")
#module(load="imtcp")
/* block comment
module(load="imudp") */
global(workDirectory="/var/lib/rsyslog")
include(file="/etc/rsyslog.d/*.conf" mode="optional")
*.info;mail.none;authpriv.none;cron.none /var/log/messages
authpriv.* /var/log/secure
*.emerg :omusrmsg:*
"""
EXPECT = {"port": "6514", "mode": "1", "auth": ["x509/name", "x509/certvalid", "x509/fingerprint", "anon"],
          "create_forbidden_bits": "0137", "tls_drivers": ["gtls", "ossl"],
          "listener_modules": ["imtcp", "imudp", "imptcp", "imrelp"],
          "listener_directives": ["InputTCPServerRun", "UDPServerRun", "InputPTCPServerRun", "InputRELPServerRun"]}


def build(files, modes=None):
    root = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(root, rel.lstrip("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
        os.chmod(p, (modes or {}).get(rel, 0o644))
    return root


def scan(root, **params):
    tool.ROOT = root
    params.setdefault("expect", EXPECT)
    return tool.scan(params)


# A stock host: no listener, no create mode, work directory default, no forwarding.
root = build({"/etc/rsyslog.conf": CONF, "/etc/rsyslog.d/listen.conf": "$SystemLogSocketName /run/x\n"})
r = scan(root, create_mode="0640")
check("stock listeners", r["listeners"]["ok"], True)
check("stock create mode missing", (r["create_mode"]["ok"], r["create_mode"]["need_dropin"]), (False, True))
check("stock workdir", r["workdir"], "/var/lib/rsyslog")
check("stock forward", (r["forward"]["ok"], r["forward"]["none"]), (False, True))
check("stock rules", [x["text"] for x in r["rules"]][:2],
      ["*.info;mail.none;authpriv.none;cron.none /var/log/messages", "authpriv.* /var/log/secure"])
check("stock files", r["files"], ["/etc/rsyslog.conf", "/etc/rsyslog.d/listen.conf"])

# Listeners in both syntaxes, one of them over several lines, and an included file outside
# /etc/rsyslog.d that the role does not edit.
tool.ROOT = ""
root2 = tempfile.mkdtemp()
os.makedirs(root2 + "/etc/extra")
with open(root2 + "/etc/extra/more.conf", "w") as fh:
    fh.write('input(type="imrelp" port="2514")\n')
with open(root2 + "/etc/rsyslog.conf", "w") as fh:
    fh.write(CONF + 'module(load="imtcp")\ninput(type="imtcp"\n      port="514")\n$ModLoad imudp\n'
             '$UDPServerRun 514\n$IncludeConfig /etc/extra/*.conf\n')
r = scan(root2)
found = [e["text"] for e in r["listeners"]["found"]]
check("listener count", len(found), 5)
check("listener multi-line joined", 'input(type="imtcp" port="514")' in found, True)
check("listener edits only in editable files", len(r["listeners"]["edits"]), 4)
check("listener not editable", [e["file"] for e in r["listeners"]["unedited"]], ["/etc/extra/more.conf"])
r_ls = scan(root2, log_server=True)
check("log server leaves listeners", r_ls["listeners"]["edits"], [])
check("commented listener ignored", any("imudp" in t and t.startswith("module") for t in found), False)

# Apply the planned edits: each statement is commented out line by line; a second scan is clean.
tool.ROOT = root2
res = tool.apply({"edits": r["listeners"]["edits"], "validator": ["true"]})
check("apply result", res, 0)
r2 = scan(root2)
check("listeners after apply", [e["file"] for e in r2["listeners"]["found"]], ["/etc/extra/more.conf"])
text = open(root2 + "/etc/rsyslog.conf").read()
check("multi-line statement commented", '#input(type="imtcp"\n#      port="514")' in text, True)

# File creation mode: a different value in an editable file is rewritten in place.
root = build({"/etc/rsyslog.conf": CONF + '$FileCreateMode 0600\nglobal(fileCreateMode="0644")\n'})
r = scan(root, create_mode="0640")
check("create mode statements", [c["value"] for c in r["create_mode"]["statements"]], ["0600", "0644"])
check("create mode not ok", (r["create_mode"]["ok"], r["create_mode"]["site_ok"]), (False, False))
check("create mode edits", [e["replace"] for e in r["create_mode"]["edits"]],
      ["$FileCreateMode 0640", 'global(fileCreateMode="0640")'])
tool.ROOT = root
check("apply create mode", tool.apply({"edits": r["create_mode"]["edits"], "validator": ["true"]}), 0)
r = scan(root, create_mode="0640")
check("create mode after", (r["create_mode"]["ok"], r["create_mode"]["site_ok"], r["create_mode"]["edits"]), (True, True, []))
r = scan(root, create_mode="0600")
check("stricter site value differs", (r["create_mode"]["ok"], r["create_mode"]["site_ok"]), (True, False))
r = scan(build({"/etc/rsyslog.conf": CONF + 'global(fileCreateMode="0644")\n'}), create_mode="0644")
check("weaker value is site ok, not benchmark ok", (r["create_mode"]["ok"], r["create_mode"]["site_ok"]), (False, True))

# Forwarding: plain, TLS and legacy forms.
FWD = ('*.* action(type="omfwd" target="a.example.com" port="6514" protocol="tcp"\n'
       '  StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name")\n')
r = scan(build({"/etc/rsyslog.conf": CONF + FWD}))
check("tls forward", (r["forward"]["ok"], len(r["forwards"]), r["forwards"][0]["target"]), (True, 1, "a.example.com"))
r = scan(build({"/etc/rsyslog.conf": CONF + FWD + "*.* @@b.example.com:514\n"}))
check("plain legacy forward is not ok", (r["forward"]["ok"], [f["target"] for f in r["forward"]["plain"]]), (False, ["b.example.com"]))
r = scan(build({"/etc/rsyslog.conf": CONF + '*.* action(type="omfwd" target="c" port="514" protocol="udp")\n'}))
check("udp forward is not tls", r["forwards"][0]["tls"], False)
r = scan(build({"/etc/rsyslog.conf": CONF + '$DefaultNetstreamDriver gtls\n$ActionSendStreamDriverMode 1\n'
                                      '$ActionSendStreamDriverAuthMode x509/name\n*.* @@d.example.com:6514\n'}))
check("legacy tls forward", r["forward"]["ok"], True)
r = scan(build({"/etc/rsyslog.conf": CONF + 'global(DefaultNetstreamDriver="gtls" DefaultNetstreamDriverCAFile="/etc/ca.pem")\n'
                                      'if $programname == "x" then @@e.example.com:6514\n'}))
check("then-form forward found", len(r["forwards"]), 1)
check("ca setting", [c["value"] for c in r["ca"]], ["/etc/ca.pem"])

# Work directory: advanced and legacy forms; the last one wins.
r = scan(build({"/etc/rsyslog.conf": CONF + '$WorkDirectory /srv/rsyslog\n'}))
check("legacy workdir", r["workdir"], "/srv/rsyslog")

# Drop-in comparison.
root = build({"/etc/rsyslog.conf": CONF, "/etc/rsyslog.d/20-x.conf": "same\n"})
r = scan(root, dropins={"/etc/rsyslog.d/20-x.conf": "same\n", "/etc/rsyslog.d/60-y.conf": "z\n"})
check("dropin states", r["dropins"], {"/etc/rsyslog.d/20-x.conf": "same", "/etc/rsyslog.d/60-y.conf": "missing"})
r = scan(root, dropins={"/etc/rsyslog.d/20-x.conf": "other\n"})
check("dropin differs", r["dropins"], {"/etc/rsyslog.d/20-x.conf": "differs"})

# Apply: a write that the validator rejects is rolled back, a refused path is never written.
root = build({"/etc/rsyslog.conf": CONF, "/etc/rsyslog.d/old.conf": "old\n"}, {"/etc/rsyslog.d/old.conf": 0o600})
tool.ROOT = root
bad = tool.apply({"writes": [{"path": "/etc/rsyslog.d/new.conf", "content": "new\n", "mode": "0640", "owner": OWNER, "group": GROUP},
                             {"path": "/etc/rsyslog.d/old.conf", "content": "changed\n", "mode": "0640", "owner": OWNER, "group": GROUP}],
                  "removes": [], "validator": ["false"]})
check("rollback exit", bad, 1)
check("rollback removes new file", os.path.exists(root + "/etc/rsyslog.d/new.conf"), False)
check("rollback restores content", open(root + "/etc/rsyslog.d/old.conf").read(), "old\n")
check("rollback restores mode", stat.S_IMODE(os.stat(root + "/etc/rsyslog.d/old.conf").st_mode), 0o600)
check("refused path", tool.apply({"writes": [{"path": "/etc/passwd", "content": "x", "mode": "0600", "owner": OWNER, "group": GROUP}], "validator": ["true"]}), 1)
ok = tool.apply({"writes": [{"path": "/etc/rsyslog.d/new.conf", "content": "new\n", "mode": "0640", "owner": OWNER, "group": GROUP}],
                 "removes": ["/etc/rsyslog.d/old.conf"], "validator": ["true"]})
check("apply write and remove", (ok, os.path.exists(root + "/etc/rsyslog.d/new.conf"), os.path.exists(root + "/etc/rsyslog.d/old.conf")),
      (0, True, False))
check("new file mode", stat.S_IMODE(os.stat(root + "/etc/rsyslog.d/new.conf").st_mode), 0o640)
check("unchanged second apply", tool.apply({"writes": [{"path": "/etc/rsyslog.d/new.conf", "content": "new\n", "mode": "0640", "owner": OWNER, "group": GROUP}],
                                            "validator": ["false"]}), 0)

# The caller must pass every benchmark value: a missing one stops the scan with a clear message.
try:
    scan(build({"/etc/rsyslog.conf": CONF}), expect={"mode": "1"})
    check("missing expect value stops the scan", "no error", "SystemExit")
except SystemExit as exc:
    check("missing expect message", "expect.auth" in str(exc) and "expect.listener_modules" in str(exc), True)
# A listener module the caller does not list is not a listener.
r = scan(build({"/etc/rsyslog.conf": CONF + 'module(load="imtcp")\n'}),
         expect=dict(EXPECT, listener_modules=["imudp"], listener_directives=["UDPServerRun"]))
check("listener list comes from the caller", r["listeners"]["ok"], True)
# A write for an owner that does not exist is rolled back, not written with another owner.
root = build({"/etc/rsyslog.conf": CONF, "/etc/rsyslog.d/old.conf": "old\n"})
tool.ROOT = root
check("unknown owner rolls back", tool.apply({"writes": [{"path": "/etc/rsyslog.d/z.conf", "content": "z\n", "mode": "0640",
                                                            "owner": "no-such-user-x", "group": "no-such-group-x"}],
                                              "validator": ["true"]}), 1)
check("unknown owner leaves nothing", os.listdir(root + "/etc/rsyslog.d"), ["old.conf"])

# The scan output is JSON the role can parse.
json.dumps(scan(build({"/etc/rsyslog.conf": CONF})))

if failures:
    print("\n".join(failures))
    print("%d failure(s)" % len(failures))
    sys.exit(1)
print("rsyslog_tool: all checks passed")
