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
.kt-chg{font-size:.64rem;font-weight:700;padding:3px 8px;border-radius:7px;color:#fbbf24;background:rgba(251,191,36,.12);border:1px solid rgba(251,191,36,.4);white-space:nowrap;}
.kt-cl{font-family:'JetBrains Mono',monospace;font-size:.68rem;padding:3px 8px;border-radius:7px;color:#a5b4fc;background:rgba(139,92,246,.14);border:1px solid rgba(139,92,246,.35);white-space:nowrap;}
.kt-body ul{margin:0;padding-left:18px;font-size:.84rem;color:#c3cbdc;line-height:1.6;}
.kt-body pre.kt-log{max-height:260px;overflow:auto;color:#a7f3d0;}
.kt-id{font-family:'JetBrains Mono',monospace;font-size:.7rem;color:var(--muted);margin-top:12px;}
.kt-id code{background:var(--panel-2);padding:2px 6px;border-radius:6px;color:#c3cbdc;}
.kt-zz{font-size:.64rem;font-weight:700;padding:3px 8px;border-radius:7px;color:#94a3b8;background:rgba(148,163,184,.12);border:1px solid rgba(148,163,184,.35);white-space:nowrap;}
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


def _fix_first(findings, show_cluster=False):
    top = sorted((f for f in findings if f.get("severity") in ("CRITICAL", "HIGH")),
                 key=lambda i: (SEV_ORDER.index(i["severity"]), i.get("namespace", "-")))[:3]
    if not top:
        return ""
    rows = ""
    for n, f in enumerate(top, 1):
        cl = (html.escape(str(f.get("cluster", ""))) + " · ") if show_cluster else ""
        where = html.escape(str(f.get("namespace", "-"))) + "/" + html.escape(str(f.get("resource", "-")))
        rows += (f'<div class="kt-fix-i" style="--sev:{SEV_COLORS[f["severity"]]}"><span class="kt-fix-n">{n}</span>'
                 f'<div><b>{html.escape(str(f.get("issue", "")))}</b><code>{cl}{where}</code></div></div>')
    return f'<div class="kt-fix"><h5>Fix first</h5>{rows}</div>'


def _safe_block(text):
    """Make text safe inside an HTML block rendered by Markdown (no blank lines, no $ math)."""
    lines = [ln for ln in str(text).splitlines() if ln.strip()]
    return html.escape("\n".join(lines)).replace("$", "&#36;")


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


def _finding_card(item, show_cluster=False):
    sev = item.get("severity", "INFO")
    color = SEV_COLORS.get(sev, SEV_COLORS["INFO"])
    e = html.escape
    where = e(str(item.get("namespace", "-"))) + "/" + e(str(item.get("resource", "-")))
    cluster = f'<span class="kt-cl">{e(str(item.get("cluster", "")))}</span>' if show_cluster else ""
    chip = '<span class="kt-chg">recent change</span>' if item.get("recent_change") else ""
    if item.get("category") == "posture":
        chip += '<span class="kt-cl">posture</span>'
    if item.get("status") == "new":
        chip += '<span class="kt-chg">new</span>'
    rb = item.get("runbook")
    runbook = ""
    if rb:
        steps = "".join(f"<li>{_inline(s)}</li>" for s in rb.get("steps", []))
        back = "".join(f"<li>{_inline(s)}</li>" for s in rb.get("rollback", []))
        runbook = (f'<h6>Runbook: {e(str(rb.get("title", "")))} ({e(str(rb.get("source", "")))})</h6><ol>{steps}</ol>'
                   + (f'<h6>Rollback path</h6><ul>{back}</ul>' if back else ""))
    changes = ""
    if item.get("changes"):
        lis = "".join(f"<li>{e(str(c)).replace(chr(36), '&#36;')}</li>" for c in item["changes"])
        changes = f"<h6>Recent changes</h6><ul>{lis}</ul>"
    logs = ""
    if item.get("logs"):
        logs = f'<h6>Recent logs (secrets masked)</h6><pre class="kt-log">{_safe_block(item["logs"])}</pre>'
    return (
        f'<details class="kt-find" style="--sev:{color}"{" open" if sev == "CRITICAL" else ""}>'
        f'<summary><span class="kt-sev">{e(sev)}</span><div class="kt-ft"><b>{e(str(item.get("issue", "Finding")))}</b>'
        f'<code>{where}</code></div>{cluster}{chip}</summary><div class="kt-body">'
        f'<h6>Observed evidence</h6><pre>{_safe_block(item.get("evidence", "No evidence provided"))}</pre>'
        f'{changes}{logs}{runbook}'
        f'<h6>Recommended investigation</h6><p>{_inline(item.get("action", "Validate the resource and its recent events."))}</p>'
        f'{_cmd_block(item.get("action", ""))}'
        + (f'<div class="kt-id">Finding ID <code>{e(str(item["fp"]))}</code></div>' if item.get("fp") else "")
        + "</div></details>"
    )


def _incident_card(inc, show_cluster=False):
    color = SEV_COLORS.get(inc["severity"], SEV_COLORS["INFO"])
    e = html.escape
    members = "".join(f"<li><code>{e(str(m.get('namespace', '-')))}/{e(str(m.get('resource', '-')))}</code></li>"
                      for m in inc["members"][:25])
    more = f"<li>…and {inc['count'] - 25} more</li>" if inc["count"] > 25 else ""
    cluster = f'<span class="kt-cl">{e(str(inc["cluster"]))}</span>' if show_cluster else ""
    rb = inc.get("runbook") or {}
    steps = "".join(f"<li>{_inline(s)}</li>" for s in rb.get("steps", []))
    back = "".join(f"<li>{_inline(s)}</li>" for s in rb.get("rollback", []))
    book = (f'<h6>Runbook: {e(str(rb.get("title", "")))}</h6><ol>{steps}</ol>' if steps else "") + \
           (f'<h6>Rollback path</h6><ul>{back}</ul>' if back else "")
    return (
        f'<details class="kt-find" style="--sev:{color}"><summary><span class="kt-sev">{e(inc["severity"])}</span>'
        f'<div class="kt-ft"><b>{e(inc["issue"])}</b><code>{inc["count"]} resources · probable shared cause: {e(inc["cause"])}</code></div>'
        f'{cluster}</summary><div class="kt-body"><h6>Affected resources</h6><ul>{members}{more}</ul>'
        f'<h6>Recommended investigation</h6><p>{_inline(inc.get("action", ""))}</p>{book}</div></details>'
    )


def _count(findings):
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f.get("severity", "INFO")] = counts.get(f.get("severity", "INFO"), 0) + 1
    return counts


def render_results(st, d):
    findings, summary = d["findings"], d["summary"]
    fleet = d.get("fleet")
    counts = _count(findings)
    score, label, color = health(counts)
    rc = summary.get("counts", {})
    for warn in summary.get("warnings", []):
        st.warning(warn, icon="⚠️")

    e = html.escape
    recent = sum(1 for f in findings if f.get("recent_change"))
    scope = [d["context"], d["kubeconfig_name"]]
    if not fleet:
        scope += [d["namespace_label"], f'{d["namespaces_count"]} namespaces']
    kpis = [("Pods", rc.get("pods", 0)), ("Events", rc.get("events", 0)),
            ("Nodes", rc.get("nodes", 0)), ("PVCs", rc.get("PVCs", 0))]
    crit_high = counts["CRITICAL"] + counts["HIGH"]
    sub = f"{len(findings)} findings · {crit_high} critical or high priority"
    if recent:
        sub += f" · {recent} linked to a change in the last 6h"
    if d.get("snoozed_count"):
        sub += f" · {d['snoozed_count']} snoozed (hidden)"
    scope_html = "".join("<span>" + e(str(s)) + "</span>" for s in scope)
    kpi_html = "".join("<div class=kt-kpi><b>" + e(str(v)) + "</b><span>" + k + "</span></div>" for k, v in kpis)
    _md(st, f'<div class="kt-result"><div class="kt-ring" style="--p:{score};--c:{color}"><div><b>{score}</b><small>health</small></div></div>'
            f'<div><div class="kt-verdict" style="color:{color}">{label}</div>'
            f'<div class="kt-sub">{sub}. Heuristic score, not a guarantee of health.</div>'
            f'<div class="kt-scope">{scope_html}</div><div class="kt-kpis">{kpi_html}</div></div></div>')

    total = len(findings)
    if total:
        segs = "".join(f'<i style="width:{counts[s] / total * 100:.2f}%;background:{SEV_COLORS[s]}"></i>' for s in SEV_ORDER if counts[s])
    else:
        segs = '<i style="width:100%;background:#2dd4bf"></i>'
    legend = "".join(f'<span style="--c:{SEV_COLORS[s]}">{s.title()}<b>{counts[s]}</b></span>' for s in SEV_ORDER)
    _md(st, f'<div class="kt-dist"><div class="kt-bar">{segs}</div><div class="kt-legend">{legend}</div></div>')
    fix_html = _fix_first(findings, show_cluster=bool(fleet))
    if fix_html:
        _md(st, fix_html)

    import kt_store
    diff, trend, incidents = d.get("diff"), d.get("trend") or [], d.get("incidents") or []
    if diff:
        _md(st, '<div class="kt-dist"><div class="kt-legend">'
                f'<span style="--c:#f87171">New<b>{len(diff["new"])}</b></span>'
                f'<span style="--c:#2dd4bf">Resolved<b>{len(diff["resolved"])}</b></span>'
                f'<span style="--c:#94a3b8">Persisting<b>{len(diff["persisting"])}</b></span>'
                f'<span style="--c:#64748b">since {kt_store.format_ts(diff["previous_ts"])}</span></div></div>')
    elif trend:
        st.caption("First saved scan for this scope - changes will be shown from the next scan.")
    names, keys = [f"Findings  ·  {total}"], ["f"]
    if incidents:
        names.append(f"Incidents  ·  {len(incidents)}")
        keys.append("i")
    if fleet:
        names.append(f"Clusters  ·  {len(fleet)}")
        keys.append("c")
    if diff or trend:
        names.append("History")
        keys.append("h")
    names += ["Overview", "Export"]
    keys += ["o", "e"]
    tabs = dict(zip(keys, st.tabs(names)))
    tab_f, tab_c, tab_i, tab_h = tabs["f"], tabs.get("c"), tabs.get("i"), tabs.get("h")
    tab_o, tab_e = tabs["o"], tabs["e"]
    with tab_f:
        if not findings:
            hidden = d.get("snoozed_count") or 0
            extra = f" {hidden} finding(s) are snoozed; open the Snooze panel below to review them." if hidden else ""
            _md(st, '<div class="kt-empty"><b>All clear</b>No findings matched the current checks. '
                    f'This does not guarantee cluster health.{extra}</div>')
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
            clusters = sorted({str(i.get("cluster", "")) for i in findings})
            cl_sel = clusters
            if fleet:
                cl_sel = st.multiselect("Cluster", clusters, default=clusters, key="kt_cluster_filter")
            q1, q2, q3 = st.columns(3)
            only_new = q1.checkbox("Only new", key="kt_only_new", help="Findings not seen in the previous scan")
            only_chg = q2.checkbox("Only recent changes", key="kt_only_chg", help="Linked to a rollout in the last 6h")
            only_posture = q3.checkbox("Only posture", key="kt_only_posture", help="Best-practice and security checks")

            def sev_rank(i):
                return SEV_ORDER.index(i.get("severity", "INFO")) if i.get("severity", "INFO") in SEV_ORDER else 99

            keyf = {"Severity": lambda i: (sev_rank(i), i.get("namespace", "-"), i.get("resource", "-")),
                    "Namespace": lambda i: (i.get("namespace", "-"), sev_rank(i), i.get("resource", "-")),
                    "Resource": lambda i: (i.get("resource", "-"), sev_rank(i))}[sort_by]
            q = query.casefold()
            visible = [i for i in sorted(findings, key=keyf)
                       if i.get("severity") in chosen and _kind(i) in kind_sel and str(i.get("cluster", "")) in cl_sel
                       and (not only_new or i.get("status") == "new")
                       and (not only_chg or i.get("recent_change"))
                       and (not only_posture or i.get("category") == "posture")
                       and q in " ".join(str(i.get(k, "")) for k in ("issue", "namespace", "resource", "evidence", "action", "logs", "status")
                                         + ()).casefold() + " " + " ".join(map(str, i.get("changes", []))).casefold()]
            st.caption(f"Showing {len(visible)} of {total}")
            if visible:
                _md(st, "".join(_finding_card(i, show_cluster=bool(fleet)) for i in visible))
            else:
                _md(st, '<div class="kt-empty"><b>Nothing here</b>No findings match the current filters. '
                        'Widen the severity or resource type, clear the search, or untick the quick filters.</div>')
    if tab_c is not None:
        with tab_c:
            rows = []
            for s in fleet:
                cc = _count([f for f in findings if f.get("cluster") == s.get("context")])
                detail = s.get("error") or "; ".join(s.get("warnings", [])) or "-"
                rows.append({"Cluster": s.get("context"), "Kubeconfig": s.get("file"),
                             "Status": "OK" if s.get("result") == "OK" else "ERROR",
                             "Health": health(cc)[0] if s.get("result") == "OK" else None,
                             "Critical": cc["CRITICAL"], "High": cc["HIGH"], "Medium": cc["MEDIUM"],
                             "Low": cc["LOW"], "Info": cc["INFO"], "Detail": detail})
            st.dataframe(rows, hide_index=True, use_container_width=True)
    if tab_i is not None:
        with tab_i:
            st.caption("Symptoms grouped by a probable shared cause (same issue + same image, workload or namespace). "
                       "This is a heuristic grouping, not proof of a single root cause.")
            _md(st, "".join(_incident_card(i, show_cluster=bool(fleet)) for i in incidents))
    if tab_h is not None:
        with tab_h:
            if diff:
                a, b, c = st.columns(3)
                a.metric("New", len(diff["new"]))
                b.metric("Resolved", len(diff["resolved"]))
                c.metric("Persisting", len(diff["persisting"]))
                if diff["resolved"]:
                    st.markdown("#### Resolved since the previous scan")
                    st.caption("Evidence below was preserved from the previous scan, even if the pod or event no longer exists.")
                    _md(st, "".join(_finding_card(i, show_cluster=bool(fleet)) for i in diff["resolved"]))
            else:
                st.info("First saved scan for this scope - nothing to compare yet.")
            if trend:
                st.markdown("#### Recent scans")
                st.dataframe([{"When": kt_store.format_ts(r["ts"]), "Total": r["total"],
                               **{s.title(): r["counts"].get(s, 0) for s in SEV_ORDER}} for r in reversed(trend)],
                             hide_index=True, use_container_width=True)
    with tab_o:
        hot = _hotspots(findings)
        if hot:
            _md(st, f'<div class="kt-sec" style="margin-top:6px">Namespace hotspots</div><div class="kt-dist">{hot}</div>')
        a, b = st.columns(2)
        with a:
            st.dataframe([{"Resource": k, "Scanned": str(v)} for k, v in sorted(rc.items())], hide_index=True, use_container_width=True)
        with b:
            prio = {"CRITICAL": "Immediate attention", "HIGH": "High priority", "MEDIUM": "Review", "LOW": "Monitor", "INFO": "Informational"}
            st.dataframe([{"Severity": s, "Findings": counts[s], "Priority": prio[s]} for s in SEV_ORDER],
                         hide_index=True, use_container_width=True)
    with tab_e:
        a, b, c, d4 = st.columns(4)
        with a:
            st.download_button("⬇  Markdown report", data=d["report_md"], file_name=f'{d["base_name"]}.md',
                               mime="text/markdown", use_container_width=True)
        with b:
            st.download_button("⬇  JSON report", data=d["report_json"], file_name=f'{d["base_name"]}.json',
                               mime="application/json", use_container_width=True)
        with c:
            st.download_button("⬇  HTML incident report", data=d.get("report_html", ""), file_name=f'{d["base_name"]}.html',
                               mime="text/html", use_container_width=True)
        with d4:
            st.download_button("⬇  SARIF", data=d.get("report_sarif", ""), file_name=f'{d["base_name"]}.sarif',
                               mime="application/json", use_container_width=True)
        with st.expander("Preview Markdown report"):
            st.markdown(d["report_md"])
    st.caption("Heuristic diagnostics only. Validate findings before taking action. No cluster resources were changed.")


DURATIONS = {"1 hour": 1, "8 hours": 8, "1 day": 24, "3 days": 72, "7 days": 168, "30 days": 720}


def render_snooze_panel(st, active, snoozed):
    """Snooze active findings for a while, or restore snoozed ones. Local SQLite only; never touches the cluster."""
    import kt_store
    with st.expander(f"Snooze / acknowledge  ·  {len(snoozed)} snoozed"):
        st.caption("Snoozed findings are hidden from reports, alerts and the CI gate until the snooze expires. "
                   "Stored locally; nothing changes in the cluster.")
        ranked = sorted((f for f in active if f.get("fp")),
                        key=lambda f: (SEV_ORDER.index(f["severity"]) if f.get("severity") in SEV_ORDER else 99))
        if ranked:
            labels = {f"[{f.get('severity')}] {f.get('issue')} · {f.get('resource')} · {str(f['fp'])[:6]}": f["fp"]
                      for f in ranked[:200]}
            pick = st.selectbox("Finding", list(labels), key="kt_snz_pick")
            dur = st.selectbox("Duration", list(DURATIONS), index=2, key="kt_snz_dur")
            reason = st.text_input("Reason (optional)", key="kt_snz_reason", placeholder="e.g. known issue, ticket OPS-123")
            if st.button("Snooze finding", key="kt_snz_go"):
                fp = labels[pick]
                item = next(f for f in ranked if f["fp"] == fp)
                try:
                    kt_store.snooze(fp, DURATIONS[dur], reason, kt_store.finding_label(item))
                except Exception as exc:  # noqa: BLE001
                    st.error(f"Could not snooze: {type(exc).__name__}: {exc}")
                else:
                    st.rerun()
        else:
            st.caption("No active findings to snooze.")
        if snoozed:
            st.markdown("**Currently snoozed**")
            for f in snoozed:
                fp = str(f.get("fp", ""))
                left, right = st.columns([5, 1], vertical_alignment="center")
                until = kt_store.format_ts(f["snoozed_until"]) if f.get("snoozed_until") else "?"
                left.markdown(f"`{fp[:6]}` {f.get('issue', '')} · `{f.get('resource', '-')}` — until {until}"
                              + (f" — {f['snooze_reason']}" if f.get("snooze_reason") else ""))
                if right.button("Unsnooze", key=f"kt_unsnz_{fp}"):
                    try:
                        kt_store.unsnooze(fp)
                    except Exception as exc:  # noqa: BLE001
                        st.error(f"Could not unsnooze: {type(exc).__name__}: {exc}")
                    else:
                        st.rerun()


def build_html_report(findings, summaries, scope, generated):
    """Self-contained, print-friendly incident report. All dynamic text is HTML-escaped."""
    e = html.escape
    counts = _count(findings)
    score, label, _ = health(counts)
    order = sorted(findings, key=lambda i: (SEV_ORDER.index(i.get("severity", "INFO")) if i.get("severity") in SEV_ORDER else 99,
                                            str(i.get("cluster", "")), str(i.get("namespace", ""))))
    groups = {}
    for f in order:
        groups.setdefault(f.get("issue", "Finding"), []).append(f)
    causes = "".join(
        f"<li><b>{e(str(k))}</b> — {len(v)} resource(s) [{e(str(v[0].get('severity')))}]</li>"
        for k, v in sorted(groups.items(), key=lambda kv: (SEV_ORDER.index(kv[1][0].get('severity', 'INFO')) if kv[1][0].get('severity') in SEV_ORDER else 99, -len(kv[1])))[:8])
    actions = "".join(
        f"<li><b>{e(str(f.get('issue')))}</b> on <code>{e(str(f.get('cluster', '')))}/{e(str(f.get('namespace', '-')))}/{e(str(f.get('resource', '-')))}</code></li>"
        for f in order if f.get("severity") in ("CRITICAL", "HIGH"))[:6000] or "<li>No critical or high findings.</li>"
    crows = "".join(
        f"<tr><td>{e(str(s.get('context')))}</td><td>{e(str(s.get('file')))}</td><td>{e(str(s.get('result')))}</td>"
        f"<td>{e(str(s.get('error') or '; '.join(s.get('warnings', [])) or '-'))}</td></tr>" for s in summaries)
    recent = "".join(
        f"<li><code>{e(str(f.get('cluster', '')))}/{e(str(f.get('resource', '-')))}</code>: {e(str(c))}</li>"
        for f in order for c in f.get("changes", [])) or "<li>No recent changes correlated.</li>"
    detail = ""
    for f in order:
        ch = "".join(f"<li>{e(str(c))}</li>" for c in f.get("changes", []))
        detail += (
            f'<section class="f {e(str(f.get("severity", "INFO")).lower())}"><h3>[{e(str(f.get("severity")))}] {e(str(f.get("issue")))}</h3>'
            f'<p class="m">{e(str(f.get("cluster", "")))} / {e(str(f.get("namespace", "-")))} / {e(str(f.get("resource", "-")))}</p>'
            f'<h4>Evidence</h4><pre>{e(str(f.get("evidence", "")))}</pre>'
            + (f"<h4>Recent changes</h4><ul>{ch}</ul>" if ch else "")
            + (f'<h4>Recent logs (secrets masked)</h4><pre>{e(str(f["logs"]))}</pre>' if f.get("logs") else "")
            + f'<h4>Next step</h4><p>{e(str(f.get("action", "")))}</p></section>')
    css = ("body{font-family:Inter,Segoe UI,Arial,sans-serif;max-width:920px;margin:32px auto;padding:0 20px;color:#1b2333;line-height:1.5}"
           "h1{margin-bottom:0}.m{color:#667;font-size:.85rem;margin:0 0 8px}code,pre{font-family:Menlo,Consolas,monospace;font-size:.8rem}"
           "pre{background:#f4f6fa;border:1px solid #dde3ee;padding:10px;white-space:pre-wrap;word-break:break-word}"
           "table{border-collapse:collapse;width:100%}td,th{border:1px solid #dde3ee;padding:6px 8px;text-align:left;font-size:.85rem}"
           "section.f{border-left:5px solid #94a3b8;padding:4px 14px;margin:16px 0;page-break-inside:avoid}"
           "section.critical{border-color:#f43f5e}section.high{border-color:#fb923c}section.medium{border-color:#fbbf24}section.low{border-color:#38bdf8}"
           ".score{font-size:2.2rem;font-weight:800}")
    summary_line = " · ".join(f"{s.title()}: {counts[s]}" for s in SEV_ORDER)
    return (
        f'<!doctype html><html><head><meta charset="utf-8"><title>KubeTriage incident report</title><style>{css}</style></head><body>'
        f'<h1>KubeTriage incident report</h1><p class="m">Scope: {e(str(scope))} · Generated {e(str(generated))}</p>'
        f'<h2>Executive summary</h2><p><span class="score">{score}</span> / 100 — {e(label)}</p><p>{e(summary_line)}</p>'
        f'<h2>Probable root causes</h2><ol>{causes or "<li>None detected.</li>"}</ol>'
        f'<h2>Priority actions</h2><ol>{actions}</ol>'
        f'<h2>Clusters</h2><table><tr><th>Cluster</th><th>Kubeconfig</th><th>Status</th><th>Detail</th></tr>{crows}</table>'
        f'<h2>Recent changes</h2><ul>{recent}</ul><h2>Detailed findings</h2>{detail or "<p>No findings.</p>"}'
        '<h2>Limitations</h2><p>Heuristic, read-only analysis of Kubernetes API data at scan time. Logs are limited to a few pods and '
        'masked on a best-effort basis. Certificate expiry and node capacity are not assessed. Validate before acting.</p></body></html>')




def render_footer(st):
    _md(st, '<div class="kt-footer">KUBETRIAGE · READ-ONLY KUBERNETES INCIDENT TRIAGE</div>')
