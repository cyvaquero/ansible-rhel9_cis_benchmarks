# Read-only scanner for 6.1.3.1 (access to the log files under /var/log). The role passes it to
# the managed node's Python with `python -c`, so keep it standard library only and compatible
# with Python 3.9. It never writes anything.
#
#   logfile_scan.py scan PARAMS_JSON
#       Walks /var/log without following links (a link, a directory or a device is never a
#       log file here) and puts every regular file in one class, by name and owner: login,
#       journal, package and cloud (by the name patterns the role passes), service (a file
#       whose owner is not an owner of the general class and has no login shell listed in
#       /etc/shells, or no account at all) and general (everything else). The directories named
#       in "skip_dirs" (the audit logs, section 6.2) are not read.
#
#       PARAMS_JSON holds "patterns" (per class the file name patterns), "skip_dirs" (the
#       directories directly under /var/log that are not read), "expect" (per class the
#       benchmark's owners, groups and the mode bits the class forbids: the checks judge these)
#       and "site" (per class the mode the site wants as the most permissive one, and the group
#       the fix gives a file whose group is not allowed). It prints a JSON object:
#         violations  the files that fail the benchmark, with the reason
#         fixes       the changes the fix makes: path, the new mode (the file's own mode with
#                     the bits the site mode leaves out removed) and optionally a new group
#                     (owner and group are changed only where the benchmark names the fix,
#                     never for a service account's file)
#         classes     how many files are in each class
import fnmatch
import grp
import json
import os
import pwd
import stat
import sys

# Tests point this at a sample tree; every path the scanner reads goes through P().
ROOT = ""
LOG_DIR = "/var/log"


def P(path):
    return ROOT + path


def shells():
    try:
        with open(P("/etc/shells"), encoding="utf-8") as fh:
            return {ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def owner_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


def group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return None


def classify(rel, uid, valid_shells, patterns, general_owners):
    name = os.path.basename(rel)
    if any(fnmatch.fnmatch(name, p) for p in patterns["login"]):
        return "login"
    if any(fnmatch.fnmatch(name, p) for p in patterns["journal"]):
        return "journal"
    if any(fnmatch.fnmatch(rel, p) for p in patterns["package"]):
        return "package"
    if any(fnmatch.fnmatch(name, p) for p in patterns["cloud"]):
        return "cloud"
    owner = owner_name(uid)
    if owner not in general_owners:
        try:
            shell = pwd.getpwuid(uid).pw_shell
        except KeyError:
            shell = None
        if shell is None or shell not in valid_shells:
            return "service"
    return "general"


def scan(params):
    expect = params["expect"]
    site = params["site"]
    patterns = params["patterns"]
    skip_dirs = params["skip_dirs"]
    general_owners = expect["general"]["owners"]
    valid_shells = shells()
    violations, fixes = [], []
    classes = {}
    base = P(LOG_DIR)
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        if dirpath == base:
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            path = full[len(ROOT):] if ROOT else full
            rel = os.path.relpath(full, base)
            cls = classify(rel, st.st_uid, valid_shells, patterns, general_owners)
            classes[cls] = classes.get(cls, 0) + 1
            mode = st.st_mode & 0o7777
            owner = owner_name(st.st_uid) or str(st.st_uid)
            group = group_name(st.st_gid) or str(st.st_gid)
            ex = expect[cls]
            owners = list(ex["owners"])
            groups = list(ex["groups"])
            if cls == "service":
                owners.append(owner)
                try:
                    groups.append(group_name(pwd.getpwuid(st.st_uid).pw_gid) or "")
                except KeyError:
                    groups.append(group)
            reasons = []
            if mode & int(ex["forbidden_bits"], 8):
                reasons.append("mode %04o" % mode)
            if owner not in owners:
                reasons.append("owner " + owner)
            if group not in groups:
                reasons.append("group " + group)
            if reasons:
                violations.append({"path": path, "class": cls, "reasons": reasons})
            want = site[cls]
            new_mode = mode & int(want["mode"], 8)
            fix = {"path": path, "mode": "%04o" % new_mode}
            # The group is changed where the benchmark gives that fix: a file of the login,
            # journal or package class, or a general file of root or syslog.
            fix_group = ("group" in want and group not in groups
                         and (cls in ("login", "journal", "package", "cloud")
                              or (cls == "general" and owner in general_owners)))
            if fix_group:
                fix["group"] = want["group"]
            if new_mode != mode or fix_group:
                fixes.append(fix)
    return {"violations": violations, "fixes": fixes, "classes": classes}


def main(argv):
    if len(argv) < 3 or argv[1] != "scan":
        print("usage: logfile_scan.py scan PARAMS_JSON", file=sys.stderr)
        return 2
    print(json.dumps(scan(json.loads(argv[2]))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
