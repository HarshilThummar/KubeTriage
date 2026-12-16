"""KubeTriage presentation layer ("Aurora Ops" design system).

Pure HTML/CSS helpers; Streamlit is passed in as ``st`` so importing this module
never requires Streamlit (keeps the CLI lightweight).
"""

import html
import re

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLORS = {
    "CRITICAL": "#f43f5e",
    "HIGH": "#fb923c",
    "MEDIUM": "#fbbf24",
    "LOW": "#38bdf8",
    "INFO": "#94a3b8",
}
SEV_WEIGHTS = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}

_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');
:root{
  --bg:#070a12; --panel:rgba(255,255,255,.035); --panel-2:rgba(255,255,255,.06);
  --line:rgba(255,255,255,.08); --line-2:rgba(255,255,255,.14);
  --text:#e8ecf6; --muted:#8b95ab; --a1:#2dd4bf; --a2:#8b5cf6;
}
html, body, .stApp, [data-testid="stAppViewContainer"]{font-family:'Inter',system-ui,-apple-system,'Segoe UI',sans-serif;}
.stApp{
  color:var(--text);
  background:
    radial-gradient(1100px 520px at 10% -12%, rgba(45,212,191,.13), transparent 60%),
    radial-gradient(900px 480px at 95% -8%, rgba(139,92,246,.15), transparent 60%),
    var(--bg);
}
[data-testid="stHeader"]{background:transparent;}
#MainMenu, footer, [data-testid="stToolbar"]{visibility:hidden;}
.block-container{max-width:1240px;padding-top:1.1rem;padding-bottom:3rem;}
h1,h2,h3,h4{letter-spacing:-.02em;color:var(--text);}
.stApp p, .stApp label, .stApp li, .stApp span{color:inherit;}
.stApp [data-testid="stCaptionContainer"]{color:var(--muted);}

/* sidebar */
[data-testid="stSidebar"]{background:linear-gradient(180deg,#0a0f1c 0%,#070a12 100%);border-right:1px solid var(--line);}
[data-testid="stSidebar"] .block-container{padding-top:1rem;}
.kt-side-brand{display:flex;align-items:center;gap:10px;margin:4px 0 18px 0;}
.kt-side-h{font-size:.68rem;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin:18px 0 6px 0;}
.kt-safe{display:flex;gap:9px;align-items:flex-start;font-size:.82rem;color:#b6bfd2;margin:7px 0;}
.kt-safe i{font-style:normal;color:var(--a1);font-weight:700;}

/* inputs */
[data-baseweb="select"]>div, [data-baseweb="input"]>div, [data-baseweb="base-input"], textarea,
[data-testid="stFileUploaderDropzone"]{
  background:rgba(255,255,255,.04)!important;border:1px solid var(--line)!important;border-radius:11px!important;
}
[data-baseweb="select"]>div:hover, [data-baseweb="input"]>div:hover{border-color:var(--line-2)!important;}
[data-testid="stFileUploaderDropzone"]{border-style:dashed!important;}
label[data-testid="stWidgetLabel"] p{font-size:.8rem;font-weight:600;color:#c3cbdc;}

/* buttons */
[data-testid="stBaseButton-primary"], button[kind="primary"]{
  background:linear-gradient(90deg,var(--a1),var(--a2))!important;border:0!important;color:#041016!important;
  font-weight:700!important;border-radius:12px!important;padding:.72rem 1rem!important;
  box-shadow:0 10px 34px rgba(45,212,191,.18),0 2px 10px rgba(139,92,246,.2)!important;transition:transform .15s, filter .15s;
}
[data-testid="stBaseButton-primary"]:hover{transform:translateY(-1px);filter:brightness(1.08);}
[data-testid="stBaseButton-secondary"], button[kind="secondary"]{
  background:var(--panel)!important;border:1px solid var(--line-2)!important;border-radius:11px!important;color:var(--text)!important;
}
[data-testid="stBaseButton-secondary"]:hover{border-color:var(--a1)!important;color:var(--a1)!important;}

/* tabs */
[data-baseweb="tab-list"]{gap:4px;border-bottom:1px solid var(--line);}
button[data-baseweb="tab"]{background:transparent!important;color:var(--muted)!important;font-weight:600;padding:10px 16px;border-radius:10px 10px 0 0;}
button[data-baseweb="tab"][aria-selected="true"]{color:var(--text)!important;}
[data-baseweb="tab-highlight"]{background:linear-gradient(90deg,var(--a1),var(--a2))!important;height:3px!important;border-radius:3px;}
[data-baseweb="tab-border"]{display:none;}

/* misc streamlit */
[data-testid="stExpander"]{border:1px solid var(--line)!important;border-radius:12px!important;background:var(--panel);}
[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:12px;overflow:hidden;}
[data-testid="stAlert"]{border-radius:12px;border:1px solid var(--line);}
[data-testid="stProgress"] div[role="progressbar"]>div{background:linear-gradient(90deg,var(--a1),var(--a2))!important;}
hr{border-color:var(--line)!important;}

/* topbar */
.kt-top{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 18px;margin-bottom:14px;
  border:1px solid var(--line);border-radius:16px;background:linear-gradient(180deg,rgba(255,255,255,.05),rgba(255,255,255,.02));backdrop-filter:blur(10px);}
.kt-brand{display:flex;align-items:center;gap:12px;}
.kt-logo{display:grid;place-items:center;filter:drop-shadow(0 6px 16px rgba(45,212,191,.35));}
.kt-logo svg{animation:kt-pop .6s cubic-bezier(.2,.9,.3,1.2) both, kt-glow 3.2s ease-in-out 1s infinite;}
.kt-logo .kt-pulse{stroke-dasharray:100;stroke-dashoffset:100;animation:kt-draw 1.1s ease-out .35s forwards, kt-beat 3.2s ease-in-out 1.5s infinite;}
@keyframes kt-pop{from{transform:scale(.6) rotate(-12deg);opacity:0}to{transform:none;opacity:1}}
@keyframes kt-draw{to{stroke-dashoffset:0}}
@keyframes kt-beat{0%,100%{opacity:1}50%{opacity:.55}}
@keyframes kt-glow{0%,100%{filter:drop-shadow(0 0 0 rgba(45,212,191,0))}50%{filter:drop-shadow(0 0 9px rgba(45,212,191,.75))}}
@media (prefers-reduced-motion:reduce){.kt-logo svg,.kt-logo .kt-pulse{animation:none;stroke-dashoffset:0}}
.kt-name{font-weight:800;font-size:1.15rem;line-height:1.1;letter-spacing:-.02em;}
.kt-name b{background:linear-gradient(90deg,var(--a1),var(--a2));-webkit-background-clip:text;background-clip:text;color:transparent;}
.kt-tag{font-size:.74rem;color:var(--muted);margin-top:2px;}
.kt-chips{display:flex;gap:8px;flex-wrap:wrap;}
.kt-chip{font-size:.72rem;font-weight:600;padding:5px 11px;border-radius:999px;border:1px solid var(--line-2);color:#b6bfd2;background:var(--panel);}
.kt-chip.ok{color:var(--a1);border-color:rgba(45,212,191,.35);background:rgba(45,212,191,.08);}

/* stepper */
.kt-steps{display:flex;gap:10px;margin:0 0 22px 0;}
.kt-step{flex:1;display:flex;align-items:center;gap:11px;padding:11px 14px;border-radius:13px;border:1px solid var(--line);background:var(--panel);}
.kt-step .n{width:26px;height:26px;border-radius:50%;display:grid;place-items:center;font-size:.78rem;font-weight:700;
  border:1px solid var(--line-2);color:var(--muted);}
.kt-step .t{font-size:.84rem;font-weight:600;color:#c3cbdc;line-height:1.15;}
.kt-step .s{font-size:.7rem;color:var(--muted);font-weight:400;}
.kt-step.done .n{background:linear-gradient(135deg,var(--a1),var(--a2));border:0;color:#04121a;}
.kt-step.now{border-color:rgba(45,212,191,.4);background:rgba(45,212,191,.06);}
.kt-step.now .n{border-color:var(--a1);color:var(--a1);}

/* landing */
.kt-hero{padding:46px 40px;border-radius:22px;border:1px solid var(--line);margin-bottom:22px;position:relative;overflow:hidden;
  background:linear-gradient(135deg,rgba(45,212,191,.08),rgba(139,92,246,.10) 60%,rgba(255,255,255,.02));}
.kt-hero:after{content:"";position:absolute;right:-90px;top:-90px;width:340px;height:340px;border-radius:50%;
  background:radial-gradient(circle,rgba(139,92,246,.35),transparent 65%);filter:blur(10px);}
.kt-eyebrow{font-size:.72rem;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:var(--a1);}
.kt-hero h1{font-size:2.9rem;line-height:1.05;margin:12px 0 14px 0;font-weight:800;max-width:700px;}
.kt-hero h1 span{background:linear-gradient(90deg,var(--a1),var(--a2));-webkit-background-clip:text;background-clip:text;color:transparent;}
.kt-hero p{color:#aeb8cc;font-size:1.05rem;max-width:620px;margin:0;line-height:1.6;}
.kt-grid{display:grid;gap:14px;}
.kt-grid.c4{grid-template-columns:repeat(4,1fr);} .kt-grid.c3{grid-template-columns:repeat(3,1fr);}
.kt-card{padding:20px;border-radius:16px;border:1px solid var(--line);background:var(--panel);transition:border-color .2s, transform .2s;}
.kt-card:hover{border-color:rgba(45,212,191,.35);transform:translateY(-2px);}
.kt-ico{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;font-size:1.05rem;margin-bottom:12px;
  background:linear-gradient(135deg,rgba(45,212,191,.18),rgba(139,92,246,.18));border:1px solid var(--line-2);}
.kt-card h4{margin:0 0 6px 0;font-size:.98rem;} .kt-card p{margin:0;color:var(--muted);font-size:.85rem;line-height:1.55;}
.kt-sec{font-size:.72rem;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin:30px 0 12px 0;}
.kt-strip{margin-top:26px;padding:16px 20px;border-radius:14px;border:1px solid rgba(45,212,191,.25);background:rgba(45,212,191,.05);
  color:#b6c9c6;font-size:.86rem;line-height:1.6;}
.kt-strip b{color:var(--a1);}

/* result panel */
.kt-result{display:grid;grid-template-columns:168px 1fr;gap:28px;align-items:center;padding:26px 28px;border-radius:20px;
  border:1px solid var(--line);background:linear-gradient(135deg,rgba(255,255,255,.055),rgba(255,255,255,.015));margin:6px 0 16px 0;}
.kt-ring{width:150px;height:150px;border-radius:50%;display:grid;place-items:center;
  background:conic-gradient(var(--c) calc(var(--p)*1%), rgba(255,255,255,.08) 0);box-shadow:0 0 50px color-mix(in srgb, var(--c) 28%, transparent);}
.kt-ring>div{width:120px;height:120px;border-radius:50%;background:#0a0f1c;display:flex;flex-direction:column;align-items:center;justify-content:center;}
.kt-ring b{font-size:2.5rem;line-height:1;font-weight:800;letter-spacing:-.04em;}
.kt-ring small{font-size:.68rem;color:var(--muted);letter-spacing:.12em;text-transform:uppercase;margin-top:4px;}
.kt-verdict{font-size:1.45rem;font-weight:800;letter-spacing:-.02em;}
.kt-sub{color:var(--muted);font-size:.84rem;margin:4px 0 12px 0;}
.kt-scope{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px;}
.kt-scope span{font-family:'JetBrains Mono',monospace;font-size:.72rem;padding:4px 10px;border-radius:8px;background:var(--panel-2);border:1px solid var(--line);color:#c3cbdc;}
.kt-kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;}
.kt-kpi{padding:12px 14px;border-radius:12px;background:rgba(255,255,255,.04);border:1px solid var(--line);}
.kt-kpi b{display:block;font-size:1.4rem;font-weight:800;letter-spacing:-.02em;}
.kt-kpi span{font-size:.68rem;color:var(--muted);text-transform:uppercase;letter-spacing:.1em;font-weight:600;}

/* severity bar */
.kt-dist{padding:18px 22px;border-radius:16px;border:1px solid var(--line);background:var(--panel);margin-bottom:20px;}
.kt-bar{display:flex;height:10px;border-radius:999px;overflow:hidden;background:rgba(255,255,255,.06);gap:2px;}
.kt-bar i{display:block;height:100%;}
.kt-legend{display:flex;flex-wrap:wrap;gap:18px;margin-top:12px;font-size:.78rem;color:#b6bfd2;}
.kt-legend span:before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--c);margin-right:7px;}
.kt-legend b{color:var(--text);margin-left:4px;}

/* finding card */
.kt-find{border:1px solid var(--line);border-left:4px solid var(--sev);border-radius:14px;margin:0 0 10px 0;
  background:linear-gradient(90deg,color-mix(in srgb, var(--sev) 7%, transparent),var(--panel) 38%);}
.kt-find summary{list-style:none;cursor:pointer;padding:14px 18px;display:flex;align-items:center;gap:14px;}
.kt-find summary::-webkit-details-marker{display:none;}
.kt-sev{font-size:.66rem;font-weight:800;letter-spacing:.1em;padding:4px 9px;border-radius:7px;color:var(--sev);
  background:color-mix(in srgb, var(--sev) 14%, transparent);border:1px solid color-mix(in srgb, var(--sev) 40%, transparent);}
.kt-ft{flex:1;min-width:0;}
.kt-ft b{display:block;font-size:.95rem;font-weight:650;}
.kt-ft code{font-family:'JetBrains Mono',monospace;font-size:.72rem;color:var(--muted);background:none;padding:0;}
.kt-find summary:after{content:"＋";color:var(--muted);font-size:1rem;}
.kt-find[open] summary:after{content:"－";}
.kt-body{padding:2px 18px 18px 18px;border-top:1px solid var(--line);}
.kt-body h6{margin:14px 0 6px 0;font-size:.68rem;font-weight:700;letter-spacing:.13em;text-transform:uppercase;color:var(--muted);}
.kt-body pre{margin:0;padding:12px 14px;border-radius:10px;background:#05070d;border:1px solid var(--line);white-space:pre-wrap;word-break:break-word;
  font-family:'JetBrains Mono',monospace;font-size:.76rem;color:#cdd5e6;}
.kt-body p{margin:0;font-size:.88rem;line-height:1.65;color:#c3cbdc;}
.kt-body p code{font-family:'JetBrains Mono',monospace;font-size:.76rem;background:var(--panel-2);padding:2px 6px;border-radius:6px;color:var(--a1);}
.kt-empty{padding:34px;text-align:center;border:1px dashed var(--line-2);border-radius:16px;color:var(--muted);}
.kt-empty b{display:block;color:var(--a1);font-size:1.1rem;margin-bottom:6px;}
.kt-footer{text-align:center;color:#59627a;font-size:.75rem;margin-top:44px;letter-spacing:.04em;}


.kt-scope-h{display:flex;align-items:center;justify-content:space-between;margin:4px 0 10px 0;}
.kt-scope-h b{font-size:1.05rem;letter-spacing:-.01em;} .kt-scope-h span{font-size:.78rem;color:#8b94a9;}
.kt-fix{padding:18px 22px;border-radius:16px;border:1px solid rgba(244,63,94,.28);margin-bottom:20px;
  background:linear-gradient(135deg,rgba(244,63,94,.09),rgba(139,92,246,.05));}
.kt-fix h5{margin:0 0 12px 0;font-size:.72rem;letter-spacing:.14em;text-transform:uppercase;color:#fda4af;font-weight:700;}
.kt-fix-i{display:flex;gap:12px;align-items:center;padding:9px 0;border-top:1px solid rgba(255,255,255,.07);}
.kt-fix-n{width:24px;height:24px;border-radius:50%;display:grid;place-items:center;font-size:.72rem;font-weight:800;color:var(--sev);
  background:color-mix(in srgb, var(--sev) 15%, transparent);border:1px solid color-mix(in srgb, var(--sev) 40%, transparent);flex:none;}
.kt-fix-i b{font-size:.9rem;font-weight:600;}
.kt-fix-i code{font-family:'JetBrains Mono',monospace;font-size:.72rem;color:#8b94a9;margin-left:8px;background:none;}
.kt-hot{display:grid;grid-template-columns:150px 1fr 34px;gap:12px;align-items:center;padding:7px 0;font-size:.82rem;}
.kt-hot code{font-family:'JetBrains Mono',monospace;font-size:.74rem;color:#c3cbdc;background:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.kt-hot .b{display:flex;height:8px;border-radius:99px;overflow:hidden;background:rgba(255,255,255,.06);}
.kt-hot .b i{display:block;height:100%;}
.kt-hot em{font-style:normal;text-align:right;color:#8b94a9;font-weight:600;}
.kt-cmd{display:block;margin-top:10px;padding:10px 12px;border-radius:10px;background:#05070d;border:1px solid rgba(45,212,191,.25);
  font-family:'JetBrains Mono',monospace;font-size:.76rem;color:#2dd4bf;word-break:break-all;}
.kt-cmd:before{content:"$ ";color:#8b94a9;}
/* smooth reruns: no dimming or flashing of stale elements */
[data-stale="true"], .stApp [data-stale="true"]{opacity:1!important;transition:none!important;}
[data-testid="stAppViewContainer"] *{scroll-behavior:auto;}
[data-testid="stProgress"]{margin:6px 0 14px 0;}
[data-testid="stProgress"] div[role="progressbar"]>div{transition:width .35s ease;}
[data-testid="stProgress"] p{font-size:.84rem;color:#b6bfd2;font-weight:500;}
[data-testid="stStatusWidget"]{display:none;}
@media (max-width:900px){
  .kt-grid.c4,.kt-grid.c3{grid-template-columns:1fr 1fr;} .kt-result{grid-template-columns:1fr;} .kt-kpis{grid-template-columns:1fr 1fr;}
  .kt-steps{flex-direction:column;} .kt-hero h1{font-size:2.1rem;}
}
</style>
"""


def _md(st, markup):
    st.markdown(markup, unsafe_allow_html=True)


def inject_css(st):
    _md(st, _CSS)


def _logo(size=40):
    return (f'<div class="kt-logo"><svg width="{size}" height="{size}" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">'
            '<defs><linearGradient id="ktg" x1="6" y1="4" x2="42" y2="44" gradientUnits="userSpaceOnUse">'
            '<stop stop-color="#2dd4bf"/><stop offset="1" stop-color="#8b5cf6"/></linearGradient></defs>'
            '<path d="M24 3 42 13.5v21L24 45 6 34.5v-21L24 3Z" fill="url(#ktg)"/>'
            '<path d="M24 3 42 13.5v21L24 45 6 34.5v-21L24 3Z" stroke="rgba(255,255,255,.35)" stroke-width="1"/>'
            '<path class="kt-pulse" pathLength="100" d="M11 25h7l3.5-8 5 15 3.5-7H37" stroke="#06101a" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>'
            '</svg></div>')


def sidebar_brand(st):
    _md(st, f'<div class="kt-side-brand">{_logo()}<div><div class="kt-name">Kube<b>Triage</b></div>'
            '<div class="kt-tag">Incident triage console</div></div></div>')


def sidebar_heading(st, text):
    _md(st, f'<div class="kt-side-h">{html.escape(text)}</div>')


def sidebar_safeguards(st):
    sidebar_heading(st, "Safeguards")
    rows = ["Read-only Kubernetes API queries", "No resource changes or deletions",
            "Namespaces fetched live from the cluster", "Uploaded credentials never persisted intentionally"]
    _md(st, "".join(f'<div class="kt-safe"><i>✓</i><span>{html.escape(r)}</span></div>' for r in rows))


def render_topbar(st, connected, scanned):
    _md(st, f'<div class="kt-top"><div class="kt-brand">{_logo()}<div><div class="kt-name">Kube<b>Triage</b></div>'
            '<div class="kt-tag">Kubernetes incident triage, in seconds</div></div></div>'
            '<div class="kt-chips"><span class="kt-chip ok">● Read-only</span>'
            '<span class="kt-chip">Multi-cluster</span><span class="kt-chip">Evidence-based</span></div></div>')
    states = ["done" if connected else "now", "", ""]
    if connected:
        states[1] = "done" if scanned else "now"
    if scanned:
        states[2] = "done"
    elif connected:
        states[2] = ""
    steps = [("Connect", "Add kubeconfig"), ("Scope", "Cluster & namespace"), ("Triage", "Run read-only scan")]
    out = "".join(
        f'<div class="kt-step {s}"><div class="n">{"✓" if s == "done" else i}</div>'
        f'<div class="t">{t}<div class="s">{sub}</div></div></div>'
        for i, (s, (t, sub)) in enumerate(zip(states, steps), 1)
    )
    _md(st, f'<div class="kt-steps">{out}</div>')


def render_landing(st):
    _md(st, '<div class="kt-hero"><div class="kt-eyebrow">Kubernetes incident triage</div>'
            "<h1>Know what's broken <span>before the pager does.</span></h1>"
            "<p>Connect a kubeconfig, pick a namespace, and get prioritised findings with the evidence and "
            "the next command to run. Entirely read-only.</p></div>")
    _md(st, '<div class="kt-sec">What it inspects</div>')
    cards = [("◈", "Pods", "CrashLoops, image pull errors, OOMKills, restart storms and pending pods."),
             ("⬡", "Nodes", "NotReady nodes and memory, disk or PID pressure."),
             ("▣", "Storage", "PersistentVolumeClaims that never bound."),
             ("↯", "Events", "Scheduling, mount and load balancer warnings, de-duplicated.")]
    _md(st, '<div class="kt-grid c4">' + "".join(
        f'<div class="kt-card"><div class="kt-ico">{i}</div><h4>{t}</h4><p>{p}</p></div>' for i, t, p in cards) + "</div>")
    _md(st, '<div class="kt-sec">How it works</div>')
    steps = [("01", "Connect", "Upload self-contained kubeconfigs in the sidebar or point to a local directory."),
             ("02", "Scope", "Select a cluster context; namespaces are loaded live from the API."),
             ("03", "Triage", "Review a health score, ranked findings and export Markdown or JSON.")]
    _md(st, '<div class="kt-grid c3">' + "".join(
        f'<div class="kt-card"><div class="kt-eyebrow">{n}</div><h4 style="margin-top:8px">{t}</h4><p>{p}</p></div>'
        for n, t, p in steps) + "</div>")
    _md(st, '<div class="kt-strip"><b>Security first.</b> Exec plugins and external credential files in uploaded kubeconfigs '
            "are rejected, files live in a private temp directory for your session, and no cluster resources are ever modified.</div>")
    render_footer(st)


def health(counts):
    score = max(0, 100 - sum(SEV_WEIGHTS.get(k, 0) * v for k, v in counts.items()))
    if counts.get("CRITICAL"):
        return score, "Critical issues detected", SEV_COLORS["CRITICAL"]
    if score >= 90:
        return score, "Healthy by current checks", "#2dd4bf"
    if score >= 60:
        return score, "Needs attention", SEV_COLORS["MEDIUM"]
    return score, "Degraded", SEV_COLORS["HIGH"]


def _inline(text):
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", html.escape(str(text)))


def _cmd_block(action):
    m = re.search(r"`(kubectl [^`]+)`", str(action))
    return f'<h6>Try this</h6><span class="kt-cmd">{html.escape(m.group(1))}</span>' if m else ""


def _kind(item):
    return str(item.get("resource", "-")).split("/")[0]


def _fix_first(findings):
    top = sorted((f for f in findings if f.get("severity") in ("CRITICAL", "HIGH")),
                 key=lambda i: (SEV_ORDER.index(i["severity"]), i.get("namespace", "-")))[:3]
    if not top:
        return ""
    rows = "".join(
        f'<div class="kt-fix-i" style="--sev:{SEV_COLORS[f["severity"]]}"><span class="kt-fix-n">{n}</span>'
        f'<div><b>{html.escape(str(f.get("issue", "")))}</b>'
        f'<code>{html.escape(str(f.get("namespace", "-")))}/{html.escape(str(f.get("resource", "-")))}</code></div></div>'
        for n, f in enumerate(top, 1))
    return f'<div class="kt-fix"><h5>Fix first</h5>{rows}</div>'


def _hotspots(findings):
    by_ns = {}
    for f in findings:
        row = by_ns.setdefault(f.get("namespace", "-"), {s: 0 for s in SEV_ORDER})
        sev = f.get("severity", "INFO")
        row[sev] = row.get(sev, 0) + 1
    ranked = sorted(by_ns.items(), key=lambda kv: -sum(kv[1].values()))[:8]
    if not ranked:
        return ""
    peak = max(sum(v.values()) for _, v in ranked)
    out = ""
    for ns, v in ranked:
        segs = "".join(f'<i style="width:{v[s] / peak * 100:.1f}%;background:{SEV_COLORS[s]}"></i>'
                       for s in SEV_ORDER if v.get(s))
        out += (f'<div class="kt-hot"><code>{html.escape(str(ns))}</code>'
                f'<div class="b">{segs}</div><em>{sum(v.values())}</em></div>')
    return out


def _finding_card(item):
    sev = item.get("severity", "INFO")
    color = SEV_COLORS.get(sev, SEV_COLORS["INFO"])
    e = html.escape
    where = f'{e(str(item.get("namespace", "-")))}/{e(str(item.get("resource", "-")))}'
    return (
        f'<details class="kt-find" style="--sev:{color}"{" open" if sev == "CRITICAL" else ""}>'
        f'<summary><span class="kt-sev">{e(sev)}</span><div class="kt-ft"><b>{e(str(item.get("issue", "Finding")))}</b>'
        f'<code>{where}</code></div></summary><div class="kt-body">'
        f'<h6>Observed evidence</h6><pre>{e(str(item.get("evidence", "No evidence provided")))}</pre>'
        f'<h6>Recommended investigation</h6><p>{_inline(item.get("action", "Validate the resource and its recent events."))}</p>'
        f'{_cmd_block(item.get("action", ""))}'
        "</div></details>"
    )


def render_results(st, d):
    findings, summary = d["findings"], d["summary"]
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f.get("severity", "INFO")] = counts.get(f.get("severity", "INFO"), 0) + 1
    score, label, color = health(counts)
    rc = summary.get("counts", {})
    for warn in summary.get("warnings", []):
        st.warning(warn, icon="⚠️")

    e = html.escape
    scope = [d["context"], d["kubeconfig_name"], d["namespace_label"], f'{d["namespaces_count"]} namespaces']
    kpis = [("Pods", rc.get("pods", 0)), ("Events", rc.get("events", 0)),
            ("Nodes", rc.get("nodes", 0)), ("PVCs", rc.get("PVCs", 0))]
    crit_high = counts["CRITICAL"] + counts["HIGH"]
    _md(st, f'<div class="kt-result"><div class="kt-ring" style="--p:{score};--c:{color}"><div><b>{score}</b><small>health</small></div></div>'
            f'<div><div class="kt-verdict" style="color:{color}">{label}</div>'
            f'<div class="kt-sub">{len(findings)} findings · {crit_high} critical or high priority. Heuristic score, not a guarantee of health.</div>'
            f'<div class="kt-scope">{"".join(f"<span>{e(str(s))}</span>" for s in scope)}</div>'
            f'<div class="kt-kpis">{"".join(f"<div class=kt-kpi><b>{e(str(v))}</b><span>{k}</span></div>" for k, v in kpis)}</div></div></div>')

    total = len(findings)
    if total:
        segs = "".join(f'<i style="width:{counts[s] / total * 100:.2f}%;background:{SEV_COLORS[s]}"></i>' for s in SEV_ORDER if counts[s])
    else:
        segs = '<i style="width:100%;background:#2dd4bf"></i>'
    legend = "".join(f'<span style="--c:{SEV_COLORS[s]}">{s.title()}<b>{counts[s]}</b></span>' for s in SEV_ORDER)
    _md(st, f'<div class="kt-dist"><div class="kt-bar">{segs}</div><div class="kt-legend">{legend}</div></div>')
    fix_html = _fix_first(findings)
    if fix_html:
        _md(st, fix_html)

    tab_f, tab_o, tab_e = st.tabs([f"Findings  ·  {total}", "Overview", "Export"])
    with tab_f:
        if not findings:
            _md(st, '<div class="kt-empty"><b>All clear</b>No findings matched the current checks. This does not guarantee cluster health.</div>')
        else:
            kinds = sorted({_kind(i) for i in findings})
            c1, c2, c3, c4 = st.columns([3, 2, 2, 2])
            with c1:
                chosen = st.multiselect("Severity", SEV_ORDER, default=[s for s in SEV_ORDER if counts[s]], key="kt_sev_filter")
            with c2:
                kind_sel = st.multiselect("Resource type", kinds, default=kinds, key="kt_kind_filter")
            with c3:
                sort_by = st.selectbox("Sort by", ["Severity", "Namespace", "Resource"], key="kt_sort")
            with c4:
                query = st.text_input("Search", placeholder="Issue, namespace…", key="kt_search")

            def sev_rank(i):
                return SEV_ORDER.index(i.get("severity", "INFO")) if i.get("severity", "INFO") in SEV_ORDER else 99

            keyf = {"Severity": lambda i: (sev_rank(i), i.get("namespace", "-"), i.get("resource", "-")),
                    "Namespace": lambda i: (i.get("namespace", "-"), sev_rank(i), i.get("resource", "-")),
                    "Resource": lambda i: (i.get("resource", "-"), sev_rank(i))}[sort_by]
            ordered = sorted(findings, key=keyf)
            q = query.casefold()
            visible = [i for i in ordered if i.get("severity") in chosen and _kind(i) in kind_sel and q in " ".join(
                str(i.get(k, "")) for k in ("issue", "namespace", "resource", "evidence", "action")).casefold()]
            st.caption(f"Showing {len(visible)} of {total}")
            if visible:
                _md(st, "".join(_finding_card(i) for i in visible))
            else:
                _md(st, '<div class="kt-empty">No findings match the current filters.</div>')
    with tab_o:
        hot = _hotspots(findings)
        if hot:
            _md(st, f'<div class="kt-sec" style="margin-top:6px">Namespace hotspots</div><div class="kt-dist">{hot}</div>')
        a, b = st.columns(2)
        with a:
            st.dataframe([{"Resource": k, "Scanned": str(v)} for k, v in [("Pods", rc.get("pods", 0)), ("Events", rc.get("events", 0)),
                          ("Nodes (cluster-wide)", rc.get("nodes", 0)), ("PersistentVolumeClaims", rc.get("PVCs", 0))]],
                         hide_index=True, use_container_width=True)
        with b:
            prio = {"CRITICAL": "Immediate attention", "HIGH": "High priority", "MEDIUM": "Review", "LOW": "Monitor", "INFO": "Informational"}
            st.dataframe([{"Severity": s, "Findings": counts[s], "Priority": prio[s]} for s in SEV_ORDER],
                         hide_index=True, use_container_width=True)
    with tab_e:
        a, b = st.columns(2)
        with a:
            st.download_button("⬇  Markdown report", data=d["report_md"], file_name=f'{d["base_name"]}.md',
                               mime="text/markdown", use_container_width=True)
        with b:
            st.download_button("⬇  JSON report", data=d["report_json"], file_name=f'{d["base_name"]}.json',
                               mime="application/json", use_container_width=True)
        with st.expander("Preview Markdown report"):
            st.markdown(d["report_md"])
    st.caption("Heuristic diagnostics only. Validate findings before taking action. No cluster resources were changed.")


def render_footer(st):
    _md(st, '<div class="kt-footer">KUBETRIAGE · READ-ONLY KUBERNETES INCIDENT TRIAGE</div>')
