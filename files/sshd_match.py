# Read-only helper for the sshd setting controls 5.1.9 to 5.1.23. `sshd -T` shows the global
# settings, and `sshd -T -C` those of one connection, so a Match block for another user, group
# or address is not seen. This reads /etc/ssh/sshd_config and every file an Include line pulls
# in (the way sshd does: a keyword in any letter case, a pattern relative to /etc/ssh, globs in
# sorted order, quotes, at most 16 levels deep) and prints, for each of the keywords it is
# given that a Match block sets, one line:
#   NAME|VALUE|FILE:LINE
# NAME is lower case, VALUE the rest of the line without quotes (a time keyword, ClientAliveInterval
# or LoginGraceTime, in seconds as sshd -T prints it: 5m is 300; text that is no time stays as written). A Match line, in the main file
# or an included one, starts a block that lasts to the next Match line of that file. An Include
# inside a Match block reads its file with the block still open; a Match inside an included
# file ends with that file. It never writes anything. The role passes it to the managed node's
# Python with `python -c`, so keep it standard library only and compatible with Python 3.9.
#
#   sshd_match.py NAME [NAME ...]
import glob
import os
import re
import shlex
import sys

SSH_DIR = "/etc/ssh"
MAX_DEPTH = 16
LINE_RE = re.compile(r"^\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*?)\s*$")
GLOB_CHARS = re.compile(r"[*?\[]")
# Keywords sshd reads as a time (sshd -T prints them in seconds).
TIME_KEYWORDS = {"clientaliveinterval", "logingracetime"}
TIME_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def unquote(text):
    try:
        return " ".join(shlex.split(text, comments=True))
    except ValueError:
        return text.strip()


def seconds(text):
    """Convert an sshd time ("90", "5m", "1h30s", units s, m, h, d, w in any case, summed) to
    seconds as sshd's convtime does; return the text unchanged when it does not parse."""
    parts = re.findall(r"(\d+)([smhdwSMHDW]?)", text)
    if not parts or "".join(n + u for n, u in parts) != text.strip():
        return text
    return str(sum(int(n) * TIME_UNITS[u.lower() or "s"] for n, u in parts))


def scan(path, names, in_match=False, depth=0, base=None, seen=None):
    """Return the (name, value, where) of the wanted keywords set inside Match blocks."""
    base = base or SSH_DIR
    found = []
    if depth >= MAX_DEPTH:
        return found
    try:
        with open(path, "r") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return found
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = LINE_RE.match(stripped)
        if not match:
            continue
        keyword = match.group(1).lower()
        rest = match.group(2)
        if keyword == "match":
            in_match = True
        elif keyword == "include":
            try:
                words = shlex.split(rest, comments=True)
            except ValueError:
                words = rest.split()
            for word in words:
                if not os.path.isabs(word):
                    word = os.path.join(base, word)
                for inc in sorted(glob.glob(word)):
                    if os.path.isfile(inc):
                        found.extend(scan(inc, names, in_match, depth + 1, base))
        elif in_match and keyword in names:
            value = unquote(rest)
            if keyword in TIME_KEYWORDS:
                value = seconds(value)
            found.append((keyword, value, "%s:%d" % (path, number)))
    return found


def main(argv):
    names = set(a.lower() for a in argv[1:])
    for name, value, where in scan(os.path.join(SSH_DIR, "sshd_config"), names):
        print("%s|%s|%s" % (name, value, where))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
