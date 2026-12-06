#!/usr/bin/env python3
"""Checks files/sshd_match.py against sample sshd trees. Needs no managed host."""
import importlib.util
import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sshd_match", os.path.join(HERE, "..", "files", "sshd_match.py"))
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

failures = []


def check(name, got, want):
    if got != want:
        failures.append("%s: got %r, want %r" % (name, got, want))


def run(files, names):
    root = tempfile.mkdtemp()
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text.replace("@ROOT@", root))
    sm.SSH_DIR = os.path.join(root, "ssh")
    got = sm.scan(os.path.join(root, "ssh", "sshd_config"), set(names))
    return [(n, v, w.replace(root + "/", "")) for n, v, w in got]


NAMES = ["permitrootlogin", "maxauthtries", "banner"]

# Global lines are not reported; lines after a Match line are.
check("global only", run({"ssh/sshd_config": "PermitRootLogin no\nMaxAuthTries 4\n"}, NAMES), [])
check("match block", run({"ssh/sshd_config": "PermitRootLogin no\nMatch Address 10.0.0.0/8\n  PermitRootLogin yes\n"
                          "  X11Forwarding yes\n    MaxAuthTries 10\n"}, NAMES),
      [("permitrootlogin", "yes", "ssh/sshd_config:3"), ("maxauthtries", "10", "ssh/sshd_config:5")])

# Letter case, =, quotes and a trailing comment; a commented line is not read.
check("forms", run({"ssh/sshd_config": "match all\n  permitrootlogin=\"yes\" # why\n  #MaxAuthTries 9\n  Banner  /etc/b\n"}, NAMES),
      [("permitrootlogin", "yes", "ssh/sshd_config:2"), ("banner", "/etc/b", "ssh/sshd_config:4")])

# An Include in the global part reads the Match blocks of the included file; one inside a Match
# block reads the whole file as part of that block; a Match in an included file does not leak out.
files = {"ssh/sshd_config": "Include @ROOT@/ssh/d/*.conf\nMatch User bob\n  Include @ROOT@/ssh/in.conf\n"
                            "Match Group g\n",
         "ssh/d/10.conf": "MaxAuthTries 3\nMatch User al\n  MaxAuthTries 8\n",
         "ssh/in.conf": "PermitRootLogin yes\n",
         "ssh/d/20.conf": "PermitRootLogin no\n"}
check("includes", run(files, NAMES),
      [("maxauthtries", "8", "ssh/d/10.conf:3"), ("permitrootlogin", "yes", "ssh/in.conf:1")])

# A relative Include is read from the ssh folder; a missing main file gives nothing.
check("relative", run({"ssh/sshd_config": "Match all\nInclude x/*.conf\n", "ssh/x/a.conf": "Banner none\n"}, NAMES),
      [("banner", "none", "ssh/x/a.conf:1")])
check("no main", run({"ssh/other": "Match all\nBanner none\n"}, NAMES), [])

# Time values are converted to seconds as sshd does; text that is no time stays, so it is judged
# (and fails) as written.
check("times", run({"ssh/sshd_config": "Match all\n ClientAliveInterval 5m\n ClientAliveInterval 1h30s\n"
                    " ClientAliveInterval 90S\n LoginGraceTime 2w1d\n ClientAliveInterval 120\n"
                    " ClientAliveInterval 5x\n ClientAliveInterval 1h 30\n"}, ["clientaliveinterval", "logingracetime"]),
      [("clientaliveinterval", "300", "ssh/sshd_config:2"), ("clientaliveinterval", "3630", "ssh/sshd_config:3"),
       ("clientaliveinterval", "90", "ssh/sshd_config:4"), ("logingracetime", "1296000", "ssh/sshd_config:5"),
       ("clientaliveinterval", "120", "ssh/sshd_config:6"), ("clientaliveinterval", "5x", "ssh/sshd_config:7"),
       ("clientaliveinterval", "1h 30", "ssh/sshd_config:8")])

if failures:
    print("\n".join(failures))
    raise SystemExit(1)
print("sshd_match: all checks passed")
