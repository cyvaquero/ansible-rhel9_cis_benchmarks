# Reader and writer for the rsyslog controls of section 6.1. The role passes it to the managed
# node's Python with `python -c`, so keep it standard library only and compatible with
# Python 3.9.
#
#   rsyslog_tool.py scan PARAMS_JSON
#       Read-only. Assembles the rsyslog configuration the way rsyslog reads it
#       (/etc/rsyslog.conf, the .conf files of /etc/rsyslog.d and every file those include),
#       splits it into statements (a statement may span lines; comments are ignored) and prints
#       one JSON object with the findings the controls need: the file creation mode
#       directives (6.1.2.3), the work directory (6.1.2.6), the remote-input listeners
#       (6.1.2.7), the logging rules (6.1.2.8), the forwarding actions and whether each is
#       TLS-protected (6.1.2.9, 6.1.2.11), the CA, certificate and key settings (6.1.2.12,
#       6.1.2.13) and whether the role's own drop-ins hold the wanted content. The edits it
#       plans (`create_mode.edits`, `listeners.edits`) name only files the role may edit: the
#       main file and the .conf files of /etc/rsyslog.d that are regular files.
#   rsyslog_tool.py apply PARAMS_JSON
#       Writes. Applies a list of edits (regular expression to replacement text, per file),
#       writes drop-in files and removes files, then validates the whole configuration with
#       the validator command (rsyslogd -N1). When validation fails every file is put back as
#       it was and nothing stays changed. It prints result=unchanged, result=changed or
#       result=rolledback and exits 1 on a rollback.
import fnmatch
import glob
import grp
import json
import os
import pwd
import re
import subprocess
import sys

# Tests point this at a sample tree; every path the tool reads or writes goes through P().
ROOT = ""

MAIN_CONF = "/etc/rsyslog.conf"
CONF_DIR = "/etc/rsyslog.d"
DEFAULT_WORKDIR = "/var/lib/rsyslog"


def P(path):
    return ROOT + path


def strip_root(path):
    return path[len(ROOT):] if ROOT and path.startswith(ROOT) else path


# --- parsing -------------------------------------------------------------------------------

def clean_lines(text):
    """Return (original lines, lines with comments blanked out, same length per line)."""
    lines = text.split("\n")
    out = []
    in_block = False
    for line in lines:
        buf = []
        quote = None
        i = 0
        while i < len(line):
            c = line[i]
            if in_block:
                if line.startswith("*/", i):
                    buf.append("  ")
                    i += 2
                    in_block = False
                else:
                    buf.append(" ")
                    i += 1
                continue
            if quote:
                buf.append(c)
                if c == "\\" and i + 1 < len(line):
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if c == quote:
                    quote = None
                i += 1
                continue
            if c in "\"'":
                quote = c
                buf.append(c)
            elif c == "#":
                buf.append(" " * (len(line) - i))
                break
            elif line.startswith("/*", i):
                in_block = True
                buf.append("  ")
                i += 2
                continue
            else:
                buf.append(c)
            i += 1
        out.append("".join(buf))
    return lines, out


def paren_delta(text):
    depth = 0
    quote = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        i += 1
    return depth


def statements(path):
    """The statements of one file: dicts with file, start line, original text and clean text."""
    try:
        with open(P(path), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    orig, clean = clean_lines(text)
    out = []
    i = 0
    while i < len(orig):
        if not clean[i].strip():
            i += 1
            continue
        start = i
        depth = paren_delta(clean[i])
        while i + 1 < len(orig) and (depth > 0 or clean[i].rstrip().endswith("\\")):
            i += 1
            depth += paren_delta(clean[i])
        out.append({
            "file": path,
            "line": start + 1,
            "orig": "\n".join(orig[start:i + 1]),
            "clean": "\n".join(clean[start:i + 1]),
            "text": re.sub(r"\s+", " ", " ".join(clean[start:i + 1])).strip(),
        })
        i += 1
    return out


def action_params(text):
    """The key=value parameters of the first action( ... ) in a statement, keys lowercased."""
    m = re.search(r"\baction\s*\(", text, re.I)
    if not m:
        return None
    depth = 1
    i = m.end()
    quote = None
    while i < len(text) and depth:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        i += 1
    body = text[m.end():i - 1]
    params = {}
    for k, v in re.findall(r'([A-Za-z_][\w.]*)\s*=\s*("(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s,)]+)', body):
        params[k.lower()] = v.strip("\"'")
    return params


def global_params(text):
    m = re.match(r"global\s*\((.*)\)\s*$", text, re.I | re.S)
    if not m:
        return None
    params = {}
    for k, v in re.findall(r'([A-Za-z_][\w.]*)\s*=\s*("(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s,)]+)', m.group(1)):
        params[k.lower()] = v.strip("\"'")
    return params


def include_targets(stmts):
    found = []
    for s in stmts:
        m = re.match(r"\$IncludeConfig\s+(\S+)", s["text"], re.I)
        if m:
            found.append(m.group(1))
        m = re.match(r"include\s*\(.*?\bfile\s*=\s*\"?([^\"\s)]+)", s["text"], re.I)
        if m:
            found.append(m.group(1))
    return found


def editable(path):
    """The files the role may edit: the main file and the .conf files of /etc/rsyslog.d, not links."""
    if os.path.islink(P(path)) or not os.path.isfile(P(path)):
        return False
    return path == MAIN_CONF or (os.path.dirname(path) == CONF_DIR and path.endswith(".conf"))


def config_files():
    files = []
    if os.path.isfile(P(MAIN_CONF)):
        files.append(MAIN_CONF)
    files += [strip_root(f) for f in sorted(glob.glob(P(CONF_DIR + "/*.conf"))) if os.path.isfile(f)]
    for _ in range(20):
        added = False
        for f in list(files):
            for target in include_targets(statements(f)):
                if os.path.isdir(P(target)):
                    cands = sorted(glob.glob(P(target) + "/*.conf"))
                else:
                    cands = sorted(glob.glob(P(target))) if re.search(r"[*?\[]", target) else [P(target)]
                for c in cands:
                    c = strip_root(c)
                    if c not in files and os.path.isfile(P(c)):
                        files.append(c)
                        added = True
        if not added:
            break
    return files


# --- scan ----------------------------------------------------------------------------------

def scan(params):
    files = config_files()
    stmts = []
    for f in files:
        stmts += statements(f)
    want_mode = params.get("create_mode")
    log_server = bool(params.get("log_server"))
    expect = params.get("expect") or {}
    # The benchmark values come from the caller, never from a fallback here: a missing one stops the scan.
    missing = [k for k in ("mode", "auth", "port", "create_forbidden_bits", "listener_modules",
                           "listener_directives", "tls_drivers") if k not in expect]
    if missing:
        raise SystemExit("rsyslog_tool: the caller did not pass expect.%s" % ", expect.".join(missing))
    listener_modules = "|".join(re.escape(m) for m in expect["listener_modules"])
    listener_directives = "|".join(re.escape(d) for d in expect["listener_directives"])
    result = {"files": files, "workdir": DEFAULT_WORKDIR}

    create = []
    listeners = []
    forwards = []
    rules = []
    ca, cert, key = [], [], []
    default_driver = ""
    legacy = {"driver": "", "mode": "", "auth": ""}

    for s in stmts:
        t = s["text"]
        ed = editable(s["file"])
        g = global_params(t)
        if g:
            if "workdirectory" in g:
                result["workdir"] = g["workdirectory"]
            if "defaultnetstreamdriver" in g:
                default_driver = g["defaultnetstreamdriver"]
        m = re.match(r"\$WorkDirectory\s+(\S+)", t, re.I)
        if m:
            result["workdir"] = m.group(1)
        m = re.match(r"\$DefaultNetstreamDriver\s+(\S+)", t, re.I)
        if m:
            default_driver = m.group(1)
        m = re.match(r"\$ActionSendStreamDriver\s+(\S+)", t, re.I)
        if m:
            legacy["driver"] = m.group(1)
        m = re.match(r"\$ActionSendStreamDriverMode\s+(\S+)", t, re.I)
        if m:
            legacy["mode"] = m.group(1)
        m = re.match(r"\$ActionSendStreamDriverAuthMode\s+(\S+)", t, re.I)
        if m:
            legacy["auth"] = m.group(1)

        # 6.1.2.3: file creation mode, in the advanced and the legacy form.
        cm = re.search(r"^\s*\$FileCreateMode\s+(0[0-7]{3})(?![0-7])", s["clean"], re.I | re.M)
        if not cm:
            cm = re.search(r"\bfileCreateMode\s*=\s*\"?(0[0-7]{3})\"?", s["clean"], re.I)
        if cm:
            entry = {"file": s["file"], "line": s["line"], "value": cm.group(1), "editable": ed}
            if want_mode and int(cm.group(1), 8) != int(want_mode, 8) and ed:
                fixed = s["orig"][:cm.start(1)] + want_mode + s["orig"][cm.end(1):]
                entry["edit"] = {"file": s["file"], "regexp": "(?m)^" + re.escape(s["orig"]) + "$", "replace": fixed}
            create.append(entry)

        # 6.1.2.7: remote-input listeners.
        if (re.match(r"module\s*\(.*?\bload\s*=\s*\"?(%s)\"?[\s,)]" % listener_modules, t, re.I)
                or re.match(r"input\s*\(.*?\btype\s*=\s*\"?(%s)\"?[\s,)]" % listener_modules, t, re.I)
                or re.match(r"\$ModLoad\s+(%s)\b" % listener_modules, t, re.I)
                or re.match(r"\$(%s)\b" % listener_directives, t, re.I)):
            entry = {"file": s["file"], "line": s["line"], "text": t, "editable": ed}
            if ed:
                commented = "\n".join("#" + ln for ln in s["orig"].split("\n"))
                entry["edit"] = {"file": s["file"], "regexp": "(?m)^" + re.escape(s["orig"]) + "$", "replace": commented}
            listeners.append(entry)

        # 6.1.2.12 and 6.1.2.13: CA, certificate and key settings, global or per action.
        params_here = dict(g or {})
        params_here.update(action_params(t) or {})
        for target, names in ((ca, ("defaultnetstreamdrivercafile", "streamdriver.cafile")),
                              (cert, ("defaultnetstreamdrivercertfile", "streamdriver.certfile")),
                              (key, ("defaultnetstreamdriverkeyfile", "streamdriver.keyfile"))):
            for n in names:
                if n in params_here:
                    target.append({"file": s["file"], "value": params_here[n]})
        for target, legacy_name in ((ca, "DefaultNetstreamDriverCAFile"), (cert, "DefaultNetstreamDriverCertFile"),
                                    (key, "DefaultNetstreamDriverKeyFile")):
            m = re.match(r"\$%s\s+(\S+)" % legacy_name, t, re.I)
            if m:
                target.append({"file": s["file"], "value": m.group(1)})

        # 6.1.2.8: selector rules.
        if re.match(r"[A-Za-z0-9_*.,;=!-]+\.[A-Za-z0-9_*.,;=!-]+\s+\S", t) and not t.startswith("$"):
            rules.append({"file": s["file"], "text": t})

        # 6.1.2.9, 6.1.2.11: forwarding actions.
        fwd = None
        ap = action_params(t)
        if ap is not None and ap.get("type", "").lower() == "omfwd":
            fwd = {"target": ap.get("target", ""), "port": ap.get("port", "514"),
                   "protocol": ap.get("protocol", "udp").lower(),
                   "driver": ap.get("streamdriver", "") or legacy["driver"] or default_driver,
                   "mode": ap.get("streamdrivermode", "") or legacy["mode"],
                   "auth": ap.get("streamdriverauthmode", "") or legacy["auth"]}
        else:
            tail = r"(@@?)(?:\([^)]*\))?(\[[^\]]+\]|[^\s:;]+)(?::(\d+))?"
            m = re.match(r"[^\s$()\"'=]+\s+-?" + tail, t) or re.search(r"\sthen\s+-?" + tail, t)
            if m and not t.startswith("$"):
                fwd = {"target": m.group(2), "port": m.group(3) or "514",
                       "protocol": "tcp" if m.group(1) == "@@" else "udp",
                       "driver": legacy["driver"] or default_driver, "mode": legacy["mode"], "auth": legacy["auth"]}
        if fwd:
            fwd["tls"] = (fwd["driver"].lower() in [d.lower() for d in expect["tls_drivers"]] and fwd["protocol"] == "tcp"
                          and str(fwd["mode"]) == str(expect["mode"])
                          and fwd["auth"].lower() in [a.lower() for a in expect["auth"]]
                          and str(fwd["port"]) == str(expect["port"]))
            fwd.update({"file": s["file"], "line": s["line"]})
            forwards.append(fwd)

    result["rules"] = rules
    result["forwards"] = forwards
    result["ca"] = [dict(c, exists=os.path.isfile(P(c["value"]))) for c in ca]
    result["cert"] = [dict(c, exists=os.path.isfile(P(c["value"]))) for c in cert]
    key_out = []
    for c in key:
        mode = ""
        if os.path.isfile(P(c["value"])):
            mode = "%04o" % (os.stat(P(c["value"])).st_mode & 0o7777)
        key_out.append(dict(c, exists=os.path.isfile(P(c["value"])), mode=mode))
    result["key"] = key_out

    forbidden = int(expect["create_forbidden_bits"], 8)
    result["create_mode"] = {
        "statements": create,
        "ok": bool(create) and all(int(c["value"], 8) & forbidden == 0 for c in create),
        "site_ok": bool(want_mode) and bool(create) and all(int(c["value"], 8) == int(want_mode, 8) for c in create),
        "edits": [c["edit"] for c in create if "edit" in c],
        "need_dropin": not create,
    }
    result["listeners"] = {
        "found": listeners,
        "ok": not listeners,
        "edits": [] if log_server else [e["edit"] for e in listeners if "edit" in e],
        "unedited": [e for e in listeners if "edit" not in e],
    }
    # A control about forwarding is fine when at least one forwarding action exists and each is
    # TLS-protected.
    result["forward"] = {
        "ok": bool(forwards) and all(f["tls"] for f in forwards),
        "none": not forwards,
        "plain": [f for f in forwards if not f["tls"]],
    }
    dropins = {}
    for path, content in (params.get("dropins") or {}).items():
        try:
            with open(P(path), encoding="utf-8") as fh:
                dropins[path] = "same" if fh.read() == content else "differs"
        except OSError:
            dropins[path] = "missing"
    result["dropins"] = dropins
    return result


# --- apply ---------------------------------------------------------------------------------

def snapshot(path):
    try:
        st = os.lstat(P(path))
    except OSError:
        return None
    with open(P(path), "rb") as fh:
        return (fh.read(), st.st_mode & 0o7777, st.st_uid, st.st_gid)


def restore(path, snap):
    if snap is None:
        try:
            os.remove(P(path))
        except OSError:
            pass
        return
    data, mode, uid, gid = snap
    with open(P(path), "wb") as fh:
        fh.write(data)
    os.chmod(P(path), mode)
    try:
        os.chown(P(path), uid, gid)
    except OSError:
        pass


def write_file(path, content, mode, owner, group):
    tmp = P(path) + ".cis-tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp, int(mode, 8))
        # An owner or group that does not exist (KeyError) or a chown that fails stops the write;
        # apply puts every file back.
        os.chown(tmp, pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid)
        os.replace(tmp, P(path))
    except (OSError, KeyError):
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def allowed_path(path):
    return path == MAIN_CONF or (os.path.dirname(path) == CONF_DIR and path.endswith(".conf"))


def apply(params):
    edits = params.get("edits") or []
    writes = params.get("writes") or []
    removes = params.get("removes") or []
    validator = params.get("validator") or ["rsyslogd", "-N1"]
    touched = sorted({e["file"] for e in edits} | {w["path"] for w in writes} | set(removes))
    for path in touched:
        if not allowed_path(path):
            print("result=refused")
            print("detail=%s is not a file the role edits" % path)
            return 1
    snaps = {p: snapshot(p) for p in touched}
    changed = []
    try:
        for e in edits:
            with open(P(e["file"]), encoding="utf-8") as fh:
                old = fh.read()
            new = re.sub(e["regexp"], lambda m, r=e["replace"]: r, old, flags=re.M)
            if new != old:
                with open(P(e["file"]), "w", encoding="utf-8") as fh:
                    fh.write(new)
                changed.append(e["file"])
        for w in writes:
            snap = snaps[w["path"]]
            if snap is None or snap[0].decode("utf-8", "replace") != w["content"] or snap[1] != int(w["mode"], 8):
                write_file(w["path"], w["content"], w["mode"], w["owner"], w["group"])
                changed.append(w["path"])
        for r in removes:
            if snaps[r] is not None:
                os.remove(P(r))
                changed.append(r)
    except (OSError, re.error, KeyError) as exc:
        for p in touched:
            restore(p, snaps[p])
        print("result=rolledback")
        print("detail=%s" % exc)
        return 1
    if not changed:
        print("result=unchanged")
        return 0
    try:
        proc = subprocess.run(validator, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, universal_newlines=True)
        ok = proc.returncode == 0
        out = proc.stdout
    except (OSError, subprocess.SubprocessError) as exc:
        ok = False
        out = str(exc)
    if not ok:
        for p in touched:
            restore(p, snaps[p])
        print("result=rolledback")
        for line in out.strip().splitlines()[-5:]:
            print("detail=" + line)
        return 1
    print("result=changed")
    for p in sorted(set(changed)):
        print("changed=" + p)
    return 0


def main(argv):
    if len(argv) < 3 or argv[1] not in ("scan", "apply"):
        print("usage: rsyslog_tool.py scan|apply PARAMS_JSON", file=sys.stderr)
        return 2
    params = json.loads(argv[2])
    if argv[1] == "scan":
        print(json.dumps(scan(params)))
        return 0
    return apply(params)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
