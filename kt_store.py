"""Scan history (SQLite) and new / resolved / persisting diffs for KubeTriage.

Stored findings keep full evidence and (already masked) logs, so evidence from
short-lived pods and events survives after the objects disappear.
"""
import hashlib
import json
import math
import os
import sqlite3
import time
from pathlib import Path

RETENTION_SCANS = 200
MAX_SNOOZE_HOURS = 365 * 24


def db_path(path=None):
    if path:
        return Path(path).expanduser()
    env = os.environ.get("KUBETRIAGE_DB")
    return Path(env).expanduser() if env else Path.home() / ".kubetriage" / "history.db"


def fingerprint(finding):
    raw = "|".join(str(finding.get(k, "")) for k in ("cluster", "namespace", "resource", "issue"))
    if finding.get("container"):  # per-container findings of one pod must not collide
        raw += "|" + str(finding["container"])
    return hashlib.sha1(raw.encode("utf-8", errors="replace")).hexdigest()[:20]


def scope_key(contexts, namespace=None):
    contexts = sorted(contexts)
    if len(contexts) == 1:
        return f"{contexts[0]}/{namespace or 'all'}"
    return "fleet:" + ",".join(contexts) + f"/{namespace or 'all'}"


def _connect(path=None):
    target = db_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    new = not target.exists()
    conn = sqlite3.connect(str(target), timeout=10)
    if new:
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL,
            ts REAL NOT NULL, counts TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS findings(scan_id INTEGER NOT NULL, fp TEXT NOT NULL, data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_scans_scope ON scans(scope, ts);
        CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, fp);
        CREATE TABLE IF NOT EXISTS snoozes(fp TEXT PRIMARY KEY, until REAL NOT NULL, reason TEXT NOT NULL DEFAULT '',
            label TEXT NOT NULL DEFAULT '', created REAL NOT NULL);
        """
    )
    return conn


def _counts(findings):
    out = {}
    for item in findings:
        out[item.get("severity", "INFO")] = out.get(item.get("severity", "INFO"), 0) + 1
    return out


def track(findings, scope, path=None, now=None, clusters=None):
    """Diff `findings` against the previous scan of `scope`, annotate each finding with
    status/first_seen, record this scan, and return the diff (None if no previous scan).

    Call once per real scan, not on UI reruns. If only some clusters were scanned successfully,
    pass them as `clusters`: the diff covers just those clusters and the previous findings of the
    others are carried over, so a failed cluster is neither "resolved" nor re-reported as "new".
    """
    now = now or time.time()
    conn = _connect(path)
    try:
        prev = conn.execute("SELECT id, ts FROM scans WHERE scope=? ORDER BY id DESC LIMIT 1", (scope,)).fetchone()
        current = {}
        for f in findings:
            current.setdefault(fingerprint(f), f)
        diff = None
        first_seen = {}
        if current:
            marks = ",".join("?" * len(current))
            rows = conn.execute(
                f"SELECT f.fp, MIN(s.ts) FROM findings f JOIN scans s ON s.id=f.scan_id "
                f"WHERE s.scope=? AND f.fp IN ({marks}) GROUP BY f.fp", (scope, *current)).fetchall()
            first_seen = dict(rows)
        old, carried = {}, {}
        if prev:
            everything = {fp: json.loads(data) for fp, data in
                          conn.execute("SELECT fp, data FROM findings WHERE scan_id=?", (prev[0],))}
            if clusters is None:
                old = everything
            else:
                keep = set(clusters)
                old = {fp: d for fp, d in everything.items() if d.get("cluster") in keep}
                carried = {fp: d for fp, d in everything.items() if d.get("cluster") not in keep}
            diff = {"previous_ts": prev[1], "new": [], "persisting": [], "resolved": []}
            for fp, item in current.items():
                (diff["persisting"] if fp in old else diff["new"]).append(item)
            diff["resolved"] = [old[fp] for fp in old if fp not in current]
        for item in findings:  # every finding gets a status, including duplicate IDs
            fp = fingerprint(item)
            item["status"] = "persisting" if fp in old else "new"
            item["first_seen"] = first_seen.get(fp, now)
        stored = {**carried, **{fp: item for fp, item in current.items()}}
        totals = _counts(list(findings) + [d for fp, d in carried.items() if fp not in current])
        cur = conn.execute("INSERT INTO scans(scope, ts, counts) VALUES(?,?,?)",
                           (scope, now, json.dumps(totals)))
        conn.executemany("INSERT INTO findings(scan_id, fp, data) VALUES(?,?,?)",
                         [(cur.lastrowid, fp, json.dumps(item, default=str)) for fp, item in stored.items()])
        stale = conn.execute("SELECT id FROM scans WHERE scope=? ORDER BY id DESC LIMIT -1 OFFSET ?",
                             (scope, RETENTION_SCANS)).fetchall()
        for (sid,) in stale:
            conn.execute("DELETE FROM findings WHERE scan_id=?", (sid,))
            conn.execute("DELETE FROM scans WHERE id=?", (sid,))
        conn.commit()
        return diff
    finally:
        conn.close()


def trend(scope, path=None, limit=30):
    """Most recent scans for a scope, oldest first: [{ts, counts, total}]."""
    conn = _connect(path)
    try:
        rows = conn.execute("SELECT ts, counts FROM scans WHERE scope=? ORDER BY id DESC LIMIT ?",
                            (scope, limit)).fetchall()
    finally:
        conn.close()
    out = [{"ts": ts, "counts": json.loads(c), "total": sum(json.loads(c).values())} for ts, c in rows]
    return list(reversed(out))


def format_ts(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    except (OverflowError, OSError, ValueError):
        return "never"


def filter_diff(diff, snoozed):
    """Copy of `diff` without findings that are currently snoozed (reports hide those too)."""
    if not diff or not snoozed:
        return diff
    hidden = {fingerprint(item) for item in snoozed}
    out = dict(diff)
    for key in ("new", "persisting", "resolved"):
        out[key] = [i for i in diff[key] if fingerprint(i) not in hidden]
    return out


def diff_line(diff):
    if not diff:
        return "First scan for this scope - no previous scan to compare."
    return (f"Since {format_ts(diff['previous_ts'])}: {len(diff['new'])} new, "
            f"{len(diff['resolved'])} resolved, {len(diff['persisting'])} persisting")


# ---- snooze / acknowledge ------------------------------------------------------------

def finding_label(finding):
    where = f"{finding.get('namespace', '-')}/{finding.get('resource', '-')}"
    return f"{finding.get('issue', 'Finding')} - {finding.get('cluster', '')}/{where}"


def snooze(fp, hours, reason="", label="", path=None, now=None):
    """Hide finding `fp` until `hours` from now. Returns the expiry timestamp."""
    hours = float(hours)
    if not math.isfinite(hours) or hours <= 0:
        raise ValueError("Snooze duration must be a finite number of hours greater than zero.")
    if hours > MAX_SNOOZE_HOURS:
        raise ValueError(f"Snooze duration is limited to {MAX_SNOOZE_HOURS} hours (one year).")
    if not fp or not str(fp).strip():
        raise ValueError("A finding ID is required.")
    now = now or time.time()
    until = now + hours * 3600
    conn = _connect(path)
    try:
        conn.execute("INSERT OR REPLACE INTO snoozes(fp, until, reason, label, created) VALUES(?,?,?,?,?)",
                     (str(fp).strip(), until, str(reason)[:200], str(label)[:300], now))
        conn.commit()
    finally:
        conn.close()
    return until


def unsnooze(fp, path=None):
    """Remove a snooze. Returns True if one existed."""
    conn = _connect(path)
    try:
        cur = conn.execute("DELETE FROM snoozes WHERE fp=?", (str(fp).strip(),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def list_snoozes(path=None, now=None):
    """Active snoozes, soonest expiry first. Expired rows are purged."""
    now = now or time.time()
    conn = _connect(path)
    try:
        conn.execute("DELETE FROM snoozes WHERE until<=?", (now,))
        conn.commit()
        rows = conn.execute("SELECT fp, until, reason, label, created FROM snoozes ORDER BY until").fetchall()
    finally:
        conn.close()
    return [{"fp": fp, "until": until, "reason": reason, "label": label, "created": created}
            for fp, until, reason, label, created in rows]


def annotate(findings):
    """Set finding['fp'] (the stable ID used by snoozes and exports) on every finding."""
    for item in findings:
        item["fp"] = fingerprint(item)
    return findings


def partition(findings, path=None, now=None):
    """Split findings into (active, snoozed). Snoozed items get snoozed_until / snooze_reason.

    If the snooze store is unavailable, everything stays active: a broken database must
    never hide problems or break a scan.
    """
    annotate(findings)
    try:
        snoozes = {s["fp"]: s for s in list_snoozes(path, now)}
    except (sqlite3.Error, OSError):
        return list(findings), []
    active, snoozed = [], []
    for item in findings:
        entry = snoozes.get(item["fp"])
        if entry:
            item["snoozed_until"], item["snooze_reason"] = entry["until"], entry["reason"]
            snoozed.append(item)
        else:
            item.pop("snoozed_until", None)
            item.pop("snooze_reason", None)
            active.append(item)
    return active, snoozed
