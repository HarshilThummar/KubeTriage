"""Slack / Teams / email notifications with severity thresholds. Stdlib only."""
import json
import os
import smtplib
import ssl
import urllib.request
from email.message import EmailMessage
from urllib.parse import urlparse

import kt_netguard

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
PD_URL = "https://events.pagerduty.com/v2/enqueue"
PD_SEVERITY = {"CRITICAL": "critical", "HIGH": "error", "MEDIUM": "warning", "LOW": "info", "INFO": "info"}


def _meets(item, threshold):
    return SEV_RANK.get(str(item.get("severity", "")).upper(), 0) >= SEV_RANK.get(threshold.upper(), 4)


def alert_items(findings, threshold="CRITICAL", only_new=False):
    """Findings at/above threshold; with only_new, restricted to status == 'new' (avoids repeat spam)."""
    return [f for f in findings if _meets(f, threshold) and (not only_new or f.get("status") == "new")]


def build_summary(findings, scope, threshold="CRITICAL", diff=None, only_new=False, limit=10):
    """Short text with titles/severity/resources only - no evidence, logs or secrets."""
    hits = alert_items(findings, threshold, only_new)
    counts = {}
    for f in findings:
        counts[f.get("severity", "INFO")] = counts.get(f.get("severity", "INFO"), 0) + 1
    head = ", ".join(f"{counts[s]} {s}" for s in SEV_RANK if counts.get(s)) or "no findings"
    lines = [f"KubeTriage alert - {scope}", f"Totals: {head}"]
    if diff:
        lines.append(f"Since last scan: {len(diff['new'])} new, {len(diff['resolved'])} resolved, "
                     f"{len(diff['persisting'])} persisting")
    lines.append(f"{len(hits)} finding(s) at {threshold.upper()} or above:")
    for f in sorted(hits, key=lambda x: -SEV_RANK.get(str(x.get("severity")).upper(), 0))[:limit]:
        where = f"{f.get('cluster', '')}/{f.get('namespace', '')}".strip("/")
        lines.append(f"- [{f.get('severity')}] {f.get('issue')} - {f.get('resource')} ({where})")
    if len(hits) > limit:
        lines.append(f"...and {len(hits) - limit} more")
    return "\n".join(lines)


def top_severity(findings, threshold="CRITICAL", only_new=False):
    hits = alert_items(findings, threshold, only_new)
    if not hits:
        return threshold.upper()
    return max((str(f.get("severity", "INFO")).upper() for f in hits), key=lambda s: SEV_RANK.get(s, 0))


def build_payload(findings, scope, threshold="CRITICAL", diff=None, only_new=False, limit=50):
    """Structured alert body for generic webhooks: titles, severities and resource names only."""
    hits = sorted(alert_items(findings, threshold, only_new),
                  key=lambda x: -SEV_RANK.get(str(x.get("severity")).upper(), 0))
    totals = {}
    for f in findings:
        sev = str(f.get("severity", "INFO"))
        totals[sev] = totals.get(sev, 0) + 1
    return {
        "source": "kubetriage", "scope": scope, "threshold": threshold.upper(), "totals": totals,
        "diff": ({k: len(diff[k]) for k in ("new", "resolved", "persisting")} if diff else None),
        "count": len(hits), "truncated": len(hits) > limit,
        "findings": [{"severity": f.get("severity"), "issue": f.get("issue"), "cluster": f.get("cluster"),
                      "namespace": f.get("namespace"), "resource": f.get("resource")} for f in hits[:limit]],
    }


def _post_json(url, payload, timeout=15):
    if urlparse(url).scheme != "https":
        raise ValueError("Webhook URL must use https://")
    kt_netguard.check_url(url, ("https",))
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with kt_netguard.open_no_redirect(req, timeout) as resp:  # https + host validated above; no redirects
        return resp.status


def _post(url, payload, allow_http=False, timeout=15):
    # allow_http exists only so tests can target a local mock server.
    if allow_http and urlparse(url).scheme == "http":
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.status
    return _post_json(url, payload, timeout)


def send_slack(url, text, **kw):
    return _post(url, {"text": text}, **kw)


def send_teams(url, text, **kw):
    """Classic Teams connectors accept {"text"}. Newer Workflows webhooks may require an
    Adaptive Card payload; this sends a minimal message card that both generally accept."""
    card = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": [{"type": "TextBlock", "text": text, "wrap": True}]}}],
            "text": text}
    return _post(url, card, **kw)


def send_pagerduty(key, text, severity="HIGH", dedup_key=None, url=None, **kw):
    """PagerDuty Events API v2 trigger. dedup_key groups repeats of the same alert into one incident."""
    url = url or os.environ.get("KUBETRIAGE_PAGERDUTY_URL") or PD_URL
    head = " | ".join(text.splitlines()[:2])[:1000]
    body = {"routing_key": key, "event_action": "trigger",
            "payload": {"summary": head, "source": "kubetriage",
                        "severity": PD_SEVERITY.get(str(severity).upper(), "error"),
                        "custom_details": {"summary": text[:4000]}}}
    if dedup_key:
        body["dedup_key"] = dedup_key
    return _post(url, body, **kw)


def send_webhook(url, text, payload=None, **kw):
    body = dict(payload or {})
    body["text"] = text
    return _post(url, body, **kw)


def send_email(subject, text, to, host=None, port=None, user=None, password=None, sender=None, timeout=20):
    """SMTP with STARTTLS. Settings fall back to KUBETRIAGE_SMTP_HOST/PORT/USER/PASSWORD/FROM."""
    host = host or os.environ.get("KUBETRIAGE_SMTP_HOST")
    if not host:
        raise ValueError("SMTP host not set (KUBETRIAGE_SMTP_HOST)")
    port = int(port or os.environ.get("KUBETRIAGE_SMTP_PORT", 587))
    user = user or os.environ.get("KUBETRIAGE_SMTP_USER")
    password = password or os.environ.get("KUBETRIAGE_SMTP_PASSWORD")
    sender = sender or os.environ.get("KUBETRIAGE_SMTP_FROM") or user or "kubetriage@localhost"
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, sender, to
    msg.set_content(text)
    if port == 465:
        smtp_cm = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        smtp_cm = smtplib.SMTP(host, port, timeout=timeout)
    with smtp_cm as smtp:
        if port != 465 and os.environ.get("KUBETRIAGE_SMTP_STARTTLS", "1") != "0":
            smtp.starttls(context=ssl.create_default_context())
        if user and password:
            smtp.login(user, password)
        smtp.send_message(msg)


def notify(text, slack=None, teams=None, email_to=None, subject="KubeTriage alert", *,
           pagerduty=None, webhook=None, dedup_key=None, severity="HIGH", payload=None, **kw):
    """Send to every configured channel; returns {channel: 'ok' | 'error: ...'}."""
    results = {}
    for name, fn, arg in (("slack", send_slack, slack), ("teams", send_teams, teams)):
        if arg:
            try:
                fn(arg, text, **kw)
                results[name] = "ok"
            except Exception as exc:  # noqa: BLE001
                results[name] = f"error: {type(exc).__name__}"
    if pagerduty:
        try:
            send_pagerduty(pagerduty, text, severity, dedup_key, **kw)
            results["pagerduty"] = "ok"
        except Exception as exc:  # noqa: BLE001
            results["pagerduty"] = f"error: {type(exc).__name__}"
    if webhook:
        try:
            send_webhook(webhook, text, payload, **kw)
            results["webhook"] = "ok"
        except Exception as exc:  # noqa: BLE001
            results["webhook"] = f"error: {type(exc).__name__}"
    if email_to:
        try:
            send_email(subject, text, email_to)
            results["email"] = "ok"
        except Exception as exc:  # noqa: BLE001
            results["email"] = f"error: {type(exc).__name__}: {exc}"
    return results
