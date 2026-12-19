# Read-only helper for 5.1.12. It tells how the role's own SSH connection was authenticated, so
# the control does not turn GSSAPIAuthentication off under a host whose logins depend on it. It
# reads sshd's log text on standard input (journal lines or /var/log/secure lines) and looks for
# the "Accepted <method> for <user> from <address> port <port>" line of the connection named by
# its one argument, the SSH_CONNECTION value of the role's own session ("client-address
# client-port server-address server-port"). It prints one word:
#   gssapi    the connection was accepted with a GSSAPI method (gssapi-with-mic, gssapi-keyex)
#   other     it was accepted with another method (publickey, password, ...)
#   unknown   no matching line, or the argument has no address and port to match
# The last matching line wins (a source port is reused only after the old connection is gone).
# It never writes anything and never reads a file itself. The role passes it to the managed
# node's Python with `python -c`, so keep it standard library only and compatible with Python 3.9.
#
#   sshd_auth_method.py "CLIENT_ADDR CLIENT_PORT SERVER_ADDR SERVER_PORT" < log
import re
import sys

ACCEPTED_RE = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")


def method(conn, text):
    parts = conn.split()
    if len(parts) < 2 or not parts[1].isdigit():
        return "unknown"
    found = None
    for line in text.splitlines():
        m = ACCEPTED_RE.search(line)
        if m and m.group(3) == parts[0] and m.group(4) == parts[1]:
            found = m.group(1)
    if found is None:
        return "unknown"
    return "gssapi" if found.lower().startswith("gssapi") else "other"


if __name__ == "__main__":
    print(method(sys.argv[1] if len(sys.argv) > 1 else "", sys.stdin.read()))
