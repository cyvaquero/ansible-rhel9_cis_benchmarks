#!/usr/bin/env python3
"""Checks files/sshd_includes.py against sample sshd trees. Needs no managed host."""
import importlib.util
import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sshd_includes", os.path.join(HERE, "..", "files", "sshd_includes.py"))
inc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inc)

failures = []


def check(name, got, want):
    if got != want:
        failures.append("%s: got %r, want %r" % (name, got, want))


def tree(files):
    root = tempfile.mkdtemp()
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text.replace("@ROOT@", root))
    inc.SSH_DIR = os.path.join(root, "ssh")
    return root


def run(root):
    files, dirs = inc.collect(os.path.join(root, "ssh", "sshd_config"))
    return [os.path.relpath(f, root) for f in files], [os.path.relpath(d, root) for d in dirs]


# The stock layout: one Include of the default folder.
root = tree({"ssh/sshd_config": "Include @ROOT@/ssh/sshd_config.d/*.conf\nPort 22\n",
             "ssh/sshd_config.d/10-a.conf": "X11Forwarding no\n"})
check("stock", run(root), (["ssh/sshd_config.d/10-a.conf"], ["ssh/sshd_config.d"]))

# A relative pattern is read from the ssh folder; another folder and a single file are followed.
root = tree({"ssh/sshd_config": "include sshd_config.d/*.conf\nInclude @ROOT@/extra/*.conf @ROOT@/single/one.conf\n",
             "ssh/sshd_config.d/10-a.conf": "\n",
             "extra/b.conf": "\n", "extra/a.conf": "\n", "extra/skip.txt": "\n",
             "single/one.conf": "\n"})
check("other folder", run(root),
      (["ssh/sshd_config.d/10-a.conf", "extra/a.conf", "extra/b.conf", "single/one.conf"],
       ["ssh/sshd_config.d", "extra"]))

# Includes inside included files, inside a Match block, with =, quotes and a comment.
root = tree({"ssh/sshd_config": "Match User bob\n  Include=\"@ROOT@/m/*.conf\" # note\n",
             "m/x.conf": "Include @ROOT@/deep/d.conf\n",
             "deep/d.conf": "Include @ROOT@/ssh/sshd_config\n"})
check("nested", run(root), (["m/x.conf", "deep/d.conf"], ["m"]))

# A loop stops, a pattern with no match is ignored, a commented Include is not followed.
root = tree({"ssh/sshd_config": "Include @ROOT@/none/*.conf\n#Include @ROOT@/c/*.conf\nInclude @ROOT@/loop.conf\n",
             "loop.conf": "Include @ROOT@/loop.conf\n", "c/c.conf": "\n"})
check("loop and none", run(root), (["loop.conf"], []))

# No main file at all.
root = tree({"ssh/other": "\n"})
check("no main", run(root), ([], []))

if failures:
    print("\n".join(failures))
    raise SystemExit(1)
print("sshd_includes: all checks passed")
