"""Streamlit panels for notifications and opt-in AI explanations (no module-level streamlit import)."""
import hashlib
import os

import kt_ai
import kt_notify

SEV_CHOICES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def render_actions(st, d):
    findings, scope, diff = d["findings"], d["scope_text"], d.get("diff")
    st.markdown("&nbsp;")
    with st.expander("🔔  Send alert summary (Slack · Teams · email · PagerDuty · webhook)"):
        st.caption("Sends titles, severities and resource names only - never evidence or logs. "
                   "Scheduled/recurring alerts run from the CLI: `python KubeTriage.py --scan all --watch 300 --alert-on CRITICAL ...`")
        c1, c2 = st.columns(2)
        present = [s for s in SEV_CHOICES if any(f.get("severity") == s for f in findings)]
        default_idx = SEV_CHOICES.index(present[0]) if present else 0
        threshold = c1.selectbox("Alert threshold", SEV_CHOICES, index=default_idx, key="kt_n_thr")
        only_new = c2.checkbox("Only findings new since last scan", value=bool(diff), disabled=not diff, key="kt_n_new")
        slack = st.text_input("Slack webhook URL (https)", type="password", key="kt_n_slack")
        teams = st.text_input("Teams webhook URL (https)", type="password", key="kt_n_teams")
        pagerduty = st.text_input("PagerDuty Events API v2 routing key", type="password", key="kt_n_pd",
                                  help="Opens (and de-duplicates) a PagerDuty incident. Not used by 'Send test message'.")
        webhook = st.text_input("Generic webhook URL (https, JSON POST)", type="password", key="kt_n_hook")
        email = st.text_input("Email to (uses KUBETRIAGE_SMTP_* environment variables)", key="kt_n_email")
        if email and not os.environ.get("KUBETRIAGE_SMTP_HOST"):
            st.warning("KUBETRIAGE_SMTP_HOST is not set in the environment that started Streamlit, so email "
                       "cannot be sent. Set KUBETRIAGE_SMTP_HOST/PORT/USER/PASSWORD (Gmail: smtp.gmail.com, "
                       "587, an App Password) and restart the app.")
        text = kt_notify.build_summary(findings, scope, threshold, diff, only_new)
        st.code(text, language=None)
        b1, b2 = st.columns(2)
        send_now = b1.button("Send now", key="kt_n_send")
        send_test = b2.button("Send test message", key="kt_n_test",
                              help="Sends a short test regardless of the threshold, to verify delivery. "
                                   "PagerDuty is skipped so no real incident is opened.")
        if send_test:
            if not (slack or teams or email or webhook):
                st.warning("Enter at least one destination (PagerDuty is not tested to avoid opening a real incident).")
            else:
                for channel, outcome in kt_notify.notify("KubeTriage test message - delivery works.",
                                                         slack or None, teams or None, email or None,
                                                         subject="KubeTriage test", webhook=webhook or None,
                                                         payload={"source": "kubetriage", "test": True}).items():
                    (st.success if outcome == "ok" else st.error)(f"{channel}: {outcome}")
        if send_now:
            if not (slack or teams or email or pagerduty or webhook):
                st.warning("Enter at least one destination.")
            elif not kt_notify.alert_items(findings, threshold, only_new):
                st.info(f"Nothing at {threshold} or above{' that is new' if only_new else ''} - not sending.")
            else:
                dedup = "kubetriage-" + hashlib.sha256(f"{scope}|{threshold}".encode()).hexdigest()[:20]
                results = kt_notify.notify(
                    text, slack or None, teams or None, email or None,
                    pagerduty=pagerduty or None, webhook=webhook or None, dedup_key=dedup,
                    severity=kt_notify.top_severity(findings, threshold, only_new),
                    payload=kt_notify.build_payload(findings, scope, threshold, diff, only_new))
                for channel, outcome in results.items():
                    (st.success if outcome == "ok" else st.error)(f"{channel}: {outcome}")
    with st.expander("🧠  AI explanation (optional, opt-in)"):
        st.caption("Bring your own model. Nothing is sent unless you enable this and click Explain. "
                   "Cluster, namespace and resource names are replaced with tokens first; logs are never sent. "
                   "Finding evidence text is sent - review the preview.")
        if not st.checkbox("I understand and want to use an external/local model", key="kt_ai_on"):
            return
        c1, c2 = st.columns(2)
        provider = c1.selectbox("Provider", ["openai", "anthropic", "ollama"], key="kt_ai_prov")
        default_model = kt_ai.DEFAULTS[provider][1]
        model = c2.text_input("Model", value=default_model, key=f"kt_ai_model_{provider}")
        base = st.text_input("Base URL (optional; OpenAI-compatible servers, remote Ollama)", key="kt_ai_base")
        key = "" if provider == "ollama" else st.text_input(
            "API key (kept in this session only; or set the provider env var)", type="password", key="kt_ai_key")
        anonymise = st.checkbox("Anonymise names before sending", value=True, key="kt_ai_anon")
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        top = sorted(findings, key=lambda f: order.index(f.get("severity", "INFO")) if f.get("severity") in order else 9)[:12]
        prompt, _ = kt_ai.build_prompt(top, anonymise)
        with st.expander("Preview exactly what will be sent"):
            st.code(prompt, language=None)
        if st.button("Explain top findings", key="kt_ai_go"):
            with st.spinner("Asking the model…"):
                try:
                    st.session_state["kt_ai_out"] = kt_ai.explain(top, provider, model or None, key or None,
                                                                  base or None, anonymise)
                except RuntimeError as exc:
                    st.session_state["kt_ai_out"] = None
                    st.error(str(exc))
        if st.session_state.get("kt_ai_out"):
            st.markdown(st.session_state["kt_ai_out"])
            st.caption("AI output can be wrong. Verify before acting.")
