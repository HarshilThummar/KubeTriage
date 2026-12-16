"""Scan history (SQLite) and new / resolved / persisting diffs for KubeTriage.

Stored findings keep full evidence and (already masked) logs, so evidence from
short-lived pods and events survives after the objects disappear.
"""
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

RETENTION_SCANS = 200


def db_path(path=None):
    if path:
        return Path(path).expanduser()
    env = os.environ.get("KUBETRIAGE_DB")
    return Path(env).expanduser() if env else Path.home() / ".kubetriage" / "history.db"


def fingerprint(finding):
    raw = "|".join(str(finding.get(k, "")) for k in ("cluster", "namespace", "resource", "issue"))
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
        """
    )
    return conn


def _counts(findings):
    out = {}
    for item in findings:
        out[item.get("severity", "INFO")] = out.get(item.get("severity", "INFO"), 0) + 1
    return out


def track(findings, scope, path=None, now=None):
    """Diff `findings` against the previous scan of `scope`, annotate each finding with
    status/first_seen, record this scan, and return the diff (None if no previous scan).

    Call once per real scan, not on UI reruns.
    """
    now = now or time.time()
    conn = _connect(path)
    try:
        prev = conn.execute("SELECT id, ts FROM scans WHERE scope=? ORDER BY id DESC LIMIT 1", (scope,)).fetchone()
        current = {fingerprint(f): f for f in findings}
        diff = None
        first_seen = {}
        if current:
            marks = ",".join("?" * len(current))
            rows = conn.execute(
                f"SELECT f.fp, MIN(s.ts) FROM findings f JOIN scans s ON s.id=f.scan_id "
                f"WHERE s.scope=? AND f.fp IN ({marks}) GROUP BY f.fp", (scope, *current)).fetchall()
            first_seen = dict(rows)
        if prev:
            old = {fp: json.loads(data) for fp, data in
                   conn.execute("SELECT fp, data FROM findings WHERE scan_id=?", (prev[0],))}
            diff = {"previous_ts": prev[1], "new": [], "persisting": [], "resolved": []}
            for fp, item in current.items():
                (diff["persisting"] if fp in old else diff["new"]).append(item)
            diff["resolved"] = [old[fp] for fp in old if fp not in current]
        for fp, item in current.items():
            item["status"] = "persisting" if fp in first_seen else "new"
            item["first_seen"] = first_seen.get(fp, now)
        cur = conn.execute("INSERT INTO scans(scope, ts, counts) VALUES(?,?,?)",
                           (scope, now, json.dumps(_counts(findings))))
        conn.executemany("INSERT INTO findings(scan_id, fp, data) VALUES(?,?,?)",
                         [(cur.lastrowid, fp, json.dumps(item, default=str)) for fp, item in current.items()])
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
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def diff_line(diff):
    if not diff:
        return "First scan for this scope - no previous scan to compare."
    return (f"Since {format_ts(diff['previous_ts'])}: {len(diff['new'])} new, "
            f"{len(diff['resolved'])} resolved, {len(diff['persisting'])} persisting")
