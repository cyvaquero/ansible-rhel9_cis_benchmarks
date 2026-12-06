# Read-only helper for the sshd file access controls 5.1.1 and 5.1.2. It reads
# /etc/ssh/sshd_config and follows every Include line the way sshd does (a keyword in any
# letter case, a pattern relative to /etc/ssh, glob expansion in sorted order, quotes, at most
# 16 levels deep), then prints one line per result:
#   file=PATH   a configuration file an Include pulled in (the main file is not listed)
#   dir=PATH    a folder that an Include pattern with a wildcard in its last part names
# A pattern that matches nothing is ignored, as in sshd. It never writes anything. The role
# passes it to the managed node's Python with `python -c`, so keep it standard library only
# and compatible with Python 3.9. SSH_DIR is the only thing the tests change.
import glob
import os
import re
import shlex
import sys

SSH_DIR = "/etc/ssh"
MAX_DEPTH = 16
INCLUDE_RE = re.compile(r"^\s*include(?:\s*=\s*|\s+)(.*)$", re.IGNORECASE)
GLOB_CHARS = re.compile(r"[*?\[]")


def patterns(path):
    """Yield the Include patterns written in one file."""
    try:
        with open(path, "r") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return
    for line in lines:
        match = INCLUDE_RE.match(line)
        if not match:
            continue
        try:
            words = shlex.split(match.group(1), comments=True)
        except ValueError:
            words = match.group(1).split()
        for word in words:
            yield word


def collect(main, ssh_dir=None):
    base = ssh_dir or SSH_DIR
    files = []
    dirs = []

    def walk(path, depth):
        if depth >= MAX_DEPTH:
            return
        for pattern in patterns(path):
            if not os.path.isabs(pattern):
                pattern = os.path.join(base, pattern)
            if GLOB_CHARS.search(os.path.basename(pattern)):
                for folder in sorted(glob.glob(os.path.dirname(pattern))):
                    if os.path.isdir(folder) and folder not in dirs:
                        dirs.append(folder)
            for found in sorted(glob.glob(pattern)):
                if os.path.isfile(found):
                    if found not in files and found != main:
                        files.append(found)
                    walk(found, depth + 1)

    walk(main, 0)
    return files, dirs


def main():
    main_file = os.path.join(SSH_DIR, "sshd_config")
    files, dirs = collect(main_file)
    for path in files:
        print("file=" + path)
    for path in dirs:
        print("dir=" + path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
