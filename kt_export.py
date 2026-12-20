"""Observability and CI exports: Prometheus textfile metrics and a findings JSON document. Stdlib only."""
import json
import os
import tempfile
import time
from datetime import datetime, timezone

from kt_ui import SEV_ORDER, health


def _esc(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def prometheus_metrics(findings, summaries, now=None):
    """Prometheus text exposition (for node_exporter's textfile collector or a Pushgateway).

    Failed clusters only report kubetriage_scan_success 0, so a failed scan is never
    mistaken for a healthy cluster."""
    ts = int(time.time() if now is None else now)
    contexts = [s.get("context") for s in summaries] or sorted({f.get("cluster", "") for f in findings})
    ok = {s.get("context"): s.get("result") == "OK" for s in summaries}
    counts_by, scan_lines, finding_lines, score_lines = {}, [], [], []
    for ctx in contexts:
        succeeded = ok.get(ctx, True)
        scan_lines.append(f'kubetriage_scan_success{{cluster="{_esc(ctx)}"}} {1 if succeeded else 0}')
        if not succeeded:
            continue
        counts = {s: 0 for s in SEV_ORDER}
        for f in findings:
            if f.get("cluster") == ctx:
                sev = f.get("severity", "INFO")
                counts[sev] = counts.get(sev, 0) + 1
        counts_by[ctx] = counts
        for sev in SEV_ORDER:
            finding_lines.append(f'kubetriage_findings{{cluster="{_esc(ctx)}",severity="{sev}"}} {counts[sev]}')
        score_lines.append(f'kubetriage_health_score{{cluster="{_esc(ctx)}"}} {health(counts)[0]}')
    out = ["# HELP kubetriage_findings Findings per cluster and severity from the last scan.",
           "# TYPE kubetriage_findings gauge", *finding_lines,
           "# HELP kubetriage_health_score Heuristic 0-100 health score per cluster.",
           "# TYPE kubetriage_health_score gauge", *score_lines,
           "# HELP kubetriage_scan_success 1 if the cluster was scanned successfully, else 0.",
           "# TYPE kubetriage_scan_success gauge", *scan_lines,
           "# HELP kubetriage_last_scan_timestamp_seconds Unix time of the last scan.",
           "# TYPE kubetriage_last_scan_timestamp_seconds gauge",
           f"kubetriage_last_scan_timestamp_seconds {ts}", ""]
    return "\n".join(out)


def findings_payload(findings, summaries, scope="", now=None):
    """Machine-readable findings for CI artifacts. Log excerpts are intentionally left out."""
    when = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc).isoformat()
    totals = {s: 0 for s in SEV_ORDER}
    for f in findings:
        sev = f.get("severity", "INFO")
        totals[sev] = totals.get(sev, 0) + 1
    return {
        "generated_at": when, "scope": scope, "totals": totals, "health_score": health(totals)[0],
        "clusters": [{"context": s.get("context"), "result": s.get("result"), "error": s.get("error")} for s in summaries],
        "findings": [{k: v for k, v in f.items() if k != "logs"} for f in findings],
    }


def write_atomic(path, text):
    """Write via a temp file in the same directory, then rename (readers never see a partial file)."""
    path = os.path.abspath(os.path.expanduser(str(path)))
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".kt-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def dumps(payload):
    return json.dumps(payload, indent=2, default=str)


_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
_SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "0.0"}


def _uri_part(value):
    """Make one URI path segment safe (Kubernetes names are mostly safe; contexts may contain ':' or '@')."""
    text = "".join(ch if (ch.isalnum() or ch in "-_.") else "-" for ch in str(value or "-"))
    return text.strip(".") or "-"


def sarif(findings, tool_version="1.0"):
    """SARIF 2.1.0 log (for code-scanning dashboards and CI viewers). Evidence and logs are omitted."""
    rules, results = {}, []
    for f in findings:
        issue = str(f.get("issue", "Finding"))
        rule_id = "KT-" + "".join(ch if ch.isalnum() else "-" for ch in issue.upper()).strip("-")[:60]
        sev = f.get("severity", "INFO")
        rules.setdefault(rule_id, {
            "id": rule_id, "name": issue, "shortDescription": {"text": issue},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(sev, "note")},
            "properties": {"security-severity": _SARIF_SCORE.get(sev, "0.0")}})
        where = f"{f.get('cluster', '')}/{f.get('namespace', '-')}/{f.get('resource', '-')}"
        uri = "k8s/" + "/".join(_uri_part(p) for p in (f.get("cluster", ""), f.get("namespace", "-"),
                                                       f.get("resource", "-"))) + ".yaml"
        results.append({
            "ruleId": rule_id, "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {"text": f"{issue} on {where}. {f.get('action', '')}".strip()},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}},
                "logicalLocations": [{"fullyQualifiedName": where, "kind": "resource"}]}],
            "partialFingerprints": {"kubetriage/v1": str(f.get("fp", ""))},
            "properties": {"severity": sev, "cluster": f.get("cluster", ""), "namespace": f.get("namespace", "-")}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "KubeTriage", "version": tool_version,
                                          "informationUri": "https://github.com/HarshilThummar/KubeTriage",
                                          "rules": list(rules.values())}},
                      "results": results}]}
