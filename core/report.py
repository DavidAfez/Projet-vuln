"""
Générateur de rapport.

À partir des résultats du moteur (y compris le score de risque calculé par
core/risk.py), produit :
  - un rapport JSON (archivage / réexploitation)
  - un rapport HTML autonome (démo, rendu, impression PDF)

Le HTML est volontairement sans dépendance externe (CSS + un peu de JS/SVG
inline) : on peut l'ouvrir, l'imprimer en PDF (bouton « Exporter en PDF » =
window.print avec une feuille de style @media print) et le joindre au rapport
final sans rien installer.

Le rapport met en avant les éléments qui font gagner des points à la
soutenance : score de risque global, couverture OWASP Top 10 2025, répartition
STRIDE / CIA, et pour chaque faille son CWE, son CVSS et sa recommandation.
"""

import html
import json
import os
from datetime import datetime

from core import pdfwriter

# Direction artistique (inspirée d'Hexnode : encre quasi noire, bleu franc,
# rouge réservé au critique). Tout le rapport (HTML + PDF) s'y réfère.
BRAND_DARK = "#020a19"
BRAND_BLUE = "#003cf5"
BRAND_BLUE_D = "#0449d1"
BRAND_SOFT = "#eef3ff"

# Couleurs de gravité en RGB 0..1 (mêmes teintes que SEVERITY_COLOR, pour le PDF)
SEVERITY_RGB = {
    "critical": (0.867, 0.027, 0.208), "high": (0.941, 0.400, 0.102),
    "medium": (0.910, 0.635, 0.047), "low": (0.333, 0.396, 0.459),
    "info": (0.541, 0.580, 0.627),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLOR = {"critical": "#dd0735", "high": "#f0661a", "medium": "#e8a20c",
                  "low": "#556575", "info": "#8a94a0"}
SEVERITY_LABEL = {"critical": "Critique", "high": "Élevé", "medium": "Moyen",
                  "low": "Faible", "info": "Info"}
SEVERITY_GROUP = {"critical": "Critiques", "high": "Élevées", "medium": "Moyennes",
                  "low": "Faibles", "info": "Informatifs"}
URGENCY_LABEL = {"critical": "immédiate", "high": "élevée", "medium": "à planifier", "low": "faible"}
EFFORT_LABEL = {"rapide": "rapide", "moderee": "modérée", "lourde": "lourde"}
EFFORT_N = {"rapide": 1, "moderee": 2, "lourde": 3}


def _grade_color(risk):
    """Couleur de la note, relue depuis la grille de core/risk.py : un ancien
    JSON (couleur d'une version précédente) s'affiche avec la palette actuelle."""
    from core.risk import GRADES
    for _, grade, _, color in GRADES:
        if grade == risk.get("grade"):
            return color
    return risk.get("color") or BRAND_DARK


_FONT_CSS = None


def _font_face():
    """@font-face Hanken Grotesk embarquée en base64 : le rapport HTML est un
    fichier autonome (consultable hors ligne) et garde la même typographie que
    la GUI. Si les fichiers de police manquent, on retombe sur la police système."""
    global _FONT_CSS
    if _FONT_CSS is None:
        import base64
        base = os.path.join(os.path.dirname(__file__), "..", "gui", "static", "fonts")
        rules = []
        for fname, rng in (("hanken-grotesk-latin.woff2",
                            "U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+2000-206F,U+20AC,U+2122,U+2212"),
                           ("hanken-grotesk-latin-ext.woff2",
                            "U+0100-02AF,U+0304,U+0308,U+0329,U+1E00-1EFF,U+20A0-20CF,U+2C60-2C7F,U+A720-A7FF")):
            try:
                with open(os.path.join(base, fname), "rb") as fh:
                    data = base64.b64encode(fh.read()).decode("ascii")
            except OSError:
                continue
            rules.append("@font-face{font-family:'Hanken Grotesk';font-weight:400 700;font-display:swap;"
                         f"src:url(data:font/woff2;base64,{data}) format('woff2');unicode-range:{rng}}}")
        _FONT_CSS = "".join(rules)
    return _FONT_CSS


def _dash(s):
    """Supprime les tirets cadratins/demi-cadratins (—, –) au profit d'une
    ponctuation ASCII lisible, où qu'ils viennent (y compris du texte des
    modules). Les traits d'union ordinaires (-) sont conservés."""
    s = str(s).replace(" — ", ", ").replace(" – ", ", ")
    s = s.replace("—", ", ").replace("–", "-")
    return s.replace("  ", " ").replace(" ,", ",")


def _e(s):
    return html.escape(_dash(s))


def save_json(scan_data: dict, out_dir="reports") -> str:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"scan_{stamp}.json")

    def clean(o):
        if isinstance(o, set):
            return sorted(o)
        raise TypeError
    with open(path, "w", encoding="utf-8") as f:
        json.dump(scan_data, f, indent=2, ensure_ascii=False, default=clean)
    return path


# --------------------------------------------------------------------------
# Composants visuels (SVG inline, aucune librairie)
# --------------------------------------------------------------------------
def _gauge(score, color, grade, level):
    import math
    r, c = 70, 2 * math.pi * 70
    off = c * (1 - score / 100)
    return f"""
    <svg viewBox="0 0 180 180" class="gauge" width="180" height="180">
      <circle cx="90" cy="90" r="70" fill="none" stroke="#e4e8eb" stroke-width="16"/>
      <circle cx="90" cy="90" r="70" fill="none" stroke="{color}" stroke-width="16"
        stroke-linecap="round" stroke-dasharray="{c:.1f}" stroke-dashoffset="{off:.1f}"
        transform="rotate(-90 90 90)"/>
      <text x="90" y="82" text-anchor="middle" font-size="40" font-weight="800" fill="{color}">{score:g}</text>
      <text x="90" y="104" text-anchor="middle" font-size="13" fill="#4a4f57">/ 100</text>
      <text x="90" y="126" text-anchor="middle" font-size="15" font-weight="700" fill="{color}">{_e(grade)} · {_e(level)}</text>
    </svg>"""


def _bars(title, data, colors=None):
    if not data:
        return ""
    mx = max(data.values()) or 1
    rows = ""
    for i, (label, val) in enumerate(data.items()):
        col = (colors or {}).get(label, BRAND_BLUE)
        w = val / mx * 100
        rows += (f'<div class="bar-row"><span class="bar-lbl">{_e(label)}</span>'
                 f'<span class="bar-track"><span class="bar-fill" style="width:{w:.0f}%;background:{col}"></span></span>'
                 f'<span class="bar-val">{val}</span></div>')
    return f'<div class="chart"><h3>{_e(title)}</h3>{rows}</div>'


def _owasp_grid(by_owasp):
    cells = ""
    for code, info in by_owasp.items():
        sev = info["max"]
        col = SEVERITY_COLOR.get(sev, "#8a94a0") if info["count"] else "#eef0f2"
        txt = "#fff" if info["count"] else "#4a4f57"
        cells += (f'<div class="owasp-cell" style="background:{col};color:{txt}" '
                  f'title="{_e(info["name"])}">'
                  f'<b>{code}</b><span>{_e(info["name"])}</span>'
                  f'<em>{info["count"] or ""}</em></div>')
    return f'<div class="owasp-grid">{cells}</div>'


def _effort_meter(effort):
    n = EFFORT_N.get(effort, 0)
    if not n:
        return ""
    segs = "".join(f'<i class="{"on" if i < n else ""}"></i>' for i in range(3))
    return f'<span class="meter">{segs}</span> {EFFORT_LABEL.get(effort, "")}'


def _finding_card(f, module_name=""):
    sev = f["severity"]
    color = SEVERITY_COLOR.get(sev, "#333")

    sig = []
    if URGENCY_LABEL.get(sev):
        sig.append(f'<span class="sig">Urgence <b style="color:{color}">{URGENCY_LABEL[sev]}</b></span>')
    if f.get("effort"):
        sig.append(f'<span class="sig">Correctif {_effort_meter(f["effort"])}</span>')
    refs = []
    if f.get("owasp"):
        refs.append(_e(f["owasp"] + (" " + f["owasp_name"] if f.get("owasp_name") else "")))
    if f.get("cwe"):
        refs.append(_e(f["cwe"]))
    if refs:
        sig.append(f'<span class="sig ref">{" · ".join(refs)}</span>')
    if module_name:
        sig.append(f'<span class="sig ref">{_e(module_name)}</span>')

    loc = ""
    if f.get("url"):
        loc = (f'<div class="loc">{_e(f["url"])}'
               f'{"  ·  paramètre : " + _e(f["parameter"]) if f.get("parameter") else ""}</div>')
    proof = ""
    if f.get("evidence") or loc:
        proof = (f'<details class="proof"><summary>Preuve technique</summary>{loc}'
                 f'{f"<pre>{_e(f['evidence'])}</pre>" if f.get("evidence") else ""}</details>')

    return f"""
    <article class="finding" style="--sev:{color}">
      <div class="finding-head">
        <span class="sev">{SEVERITY_LABEL.get(sev, sev)}</span>
        <h4>{_e(f['title'])}</h4>
        {f'<span class="cvss">CVSS {f["cvss"]}</span>' if f.get('cvss') else ''}
      </div>
      {f'<div class="signals">{"".join(sig)}</div>' if sig else ''}
      {f'<p class="desc">{_e(f["description"])}</p>' if f.get('description') else ''}
      {f'<div class="fix"><span>Remédiation</span><p>{_e(f["recommendation"])}</p></div>' if f.get('recommendation') else ''}
      {proof}
    </article>"""


def save_html(scan_data: dict, out_dir="reports") -> str:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"scan_{stamp}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_html(scan_data))
    return path


def render_html(scan_data: dict) -> str:
    risk = scan_data.get("risk", {})
    counts = risk.get("by_severity", {})
    total_vuln = risk.get("vulnerabilities", 0)

    # Aplatissement : chaque faille garde son module source, puis on regroupe
    # par gravité (priorité) plutôt que par module. C'est l'ordre de lecture
    # d'un analyste : traiter d'abord le critique.
    flat, errors = [], []
    for module in scan_data.get("results", []):
        if module.get("error"):
            errors.append(module)
        for f in module.get("findings", []):
            flat.append((f, module["module_name"]))

    groups_html = ""
    for sev in SEVERITY_ORDER:
        items = [(f, m) for (f, m) in flat if f["severity"] == sev]
        if not items:
            continue
        items.sort(key=lambda t: -(t[0].get("cvss") or 0))
        cards = "".join(_finding_card(f, m) for f, m in items)
        groups_html += (
            f'<div class="group sev-{sev}">'
            f'<h3 class="group-head"><span class="tick" style="background:{SEVERITY_COLOR[sev]}"></span>'
            f'{SEVERITY_GROUP[sev]} <span class="n">{len(items)}</span></h3>{cards}</div>')
    for m in errors:
        groups_html += (
            f'<div class="group"><article class="finding" style="--sev:{SEVERITY_COLOR["high"]}">'
            f'<div class="finding-head"><span class="sev">Erreur</span>'
            f'<h4>{_e(m["module_name"])} a échoué</h4></div>'
            f'<pre>{_e(m.get("error",""))}</pre></article></div>')
    if not groups_html:
        groups_html = '<p class="ok">Aucune vulnérabilité détectée sur la cible.</p>'

    # Triage chiffré (hors info) : repères de gravité
    triage = ""
    for s in SEVERITY_ORDER:
        if s == "info":
            continue
        n = counts.get(s, 0)
        triage += (f'<div class="tcell"><span class="tnum" style="color:{SEVERITY_COLOR[s]}">{n}</span>'
                   f'<span class="tlbl">{SEVERITY_GROUP[s]}</span></div>')

    # Contexte (enchaînement) : ports, applis web, accès obtenus
    ctx = scan_data.get("context", {})
    ctx_html = ""
    if ctx:
        ports = ", ".join(str(p) for p in ctx.get("open_ports", [])) or "aucun"
        webs = ", ".join(ctx.get("web_applications", [])) or "aucune"
        creds = ctx.get("credentials_found", [])
        creds_txt = ", ".join(c["username"] for c in creds) or "aucun"
        ctx_html = (
            f'<div class="ctx"><div><span>Ports ouverts</span>{_e(ports)}</div>'
            f'<div><span>Applications web</span>{_e(webs)}</div>'
            f'<div><span>Accès obtenus (enchaînement)</span>{_e(creds_txt)}</div></div>')

    cia = risk.get("by_cia", {})
    top = "".join(
        f'<li><span class="dot" style="background:{SEVERITY_COLOR.get(t["severity"],"#333")}"></span>'
        f'{_e(t["title"])} <span class="src">{_e(t["module"])}'
        f'{" · CVSS " + str(t["cvss"]) if t.get("cvss") else ""}</span></li>'
        for t in risk.get("top", []))

    gen = datetime.now().strftime("%d/%m/%Y à %H:%M")
    score = risk.get("score", 0)
    score_color = _grade_color(risk)

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport de sécurité : {_e(scan_data['target'])}</title>
<style>
  {_font_face()}
  :root {{ --ink:#020a19; --ink-2:#4a4f57; --ink-3:#4a4f57; --line:#e4e8eb; --line-2:#d5dade;
           --panel:#f7f7f7; --accent:{BRAND_BLUE}; --accent-d:{BRAND_BLUE_D}; --navy:{BRAND_DARK}; --soft:{BRAND_SOFT}; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:"Hanken Grotesk","Segoe UI",Arial,sans-serif; color:var(--ink);
          max-width:960px; margin:0 auto; padding:1.6rem; line-height:1.5; background:#fff; font-size:15px; }}
  h1,h2,h3,h4 {{ color:var(--ink); letter-spacing:-.02em; }}
  header.top {{ display:flex; justify-content:space-between; align-items:flex-start; gap:1rem;
                border-bottom:3px solid var(--navy); padding-bottom:.9rem; flex-wrap:wrap; }}
  h1 {{ font-size:1.5rem; margin:0 0 .35rem; color:var(--navy); }}
  .meta {{ color:var(--ink-2); font-size:.86rem; margin:.15rem 0; }}
  .meta b {{ color:var(--ink); }}
  .btn {{ background:var(--accent); color:#fff; border:none; padding:.55rem 1.1rem; border-radius:5px;
          cursor:pointer; font-size:.86rem; font-weight:600; }}
  .hero {{ display:grid; grid-template-columns:150px 1fr; gap:1.4rem; align-items:center;
           background:#fff; border:1px solid var(--line); border-radius:8px;
           padding:1.2rem 1.3rem; margin:1.2rem 0; }}
  .score-line {{ font-size:1rem; }} .score-line b {{ font-size:1.15rem; }}
  .score-caption {{ font-weight:700; margin:.2rem 0 .7rem; }}
  .kpis {{ display:flex; gap:1.6rem; flex-wrap:wrap; }}
  .kpi b {{ font-size:1.5rem; display:block; font-weight:700; }}
  .kpi span {{ font-size:.78rem; color:var(--ink-2); font-weight:500; }}
  .triage {{ display:flex; gap:0; border:1px solid var(--line-2); border-radius:6px; overflow:hidden; margin:1rem 0; }}
  .tcell {{ flex:1; padding:.6rem .8rem; border-right:1px solid var(--line); }}
  .tcell:last-child {{ border-right:none; }}
  .tnum {{ font-size:1.4rem; font-weight:700; display:block; line-height:1; }}
  .tlbl {{ font-size:.78rem; font-weight:600; }}
  .ctx {{ display:flex; gap:.7rem; flex-wrap:wrap; margin:.9rem 0 0; }}
  .ctx div {{ background:#fff; border:1px solid var(--line-2); border-radius:6px; padding:.5rem .8rem;
              font-size:.85rem; font-weight:500; }}
  .ctx span {{ display:block; color:var(--ink-3); font-size:.74rem; font-weight:600; margin-bottom:.1rem; }}
  h2.sec {{ font-size:1.2rem; margin:2rem 0 .3rem; }}
  .sec-hint {{ color:var(--ink-2); font-size:.86rem; margin:.1rem 0 1rem; }}
  .group {{ margin-bottom:1.3rem; }}
  .group-head {{ display:flex; align-items:center; gap:.5rem; font-size:1rem; margin:.3rem 0 .6rem;
                 padding-bottom:.3rem; border-bottom:1px solid var(--line-2); }}
  .group-head .tick {{ width:11px; height:11px; border-radius:2px; }}
  .group-head .n {{ color:var(--ink-3); font-weight:500; }}
  .finding {{ border:1px solid var(--line-2); border-left:4px solid var(--sev); border-radius:0 5px 5px 0;
              padding:.8rem 1rem; margin:.55rem 0; }}
  .finding-head {{ display:flex; align-items:baseline; gap:.55rem; flex-wrap:wrap; }}
  .finding-head .sev {{ font-size:.74rem; font-weight:700; color:var(--sev); text-transform:uppercase; }}
  .finding-head h4 {{ font-size:.98rem; margin:0; flex:1; min-width:200px; }}
  .finding-head .cvss {{ font-family:ui-monospace,monospace; font-size:.8rem; font-weight:700; }}
  .signals {{ display:flex; gap:.5rem .9rem; flex-wrap:wrap; margin:.45rem 0 .1rem; font-size:.8rem; color:var(--ink-2); }}
  .signals .sig {{ display:inline-flex; align-items:center; gap:.35rem; }}
  .signals .sig b {{ font-weight:600; }}
  .signals .ref {{ font-family:ui-monospace,monospace; font-size:.74rem; color:var(--ink-3); }}
  .meter {{ display:inline-flex; gap:2px; }}
  .meter i {{ width:7px; height:9px; border-radius:1px; background:var(--line-2); display:inline-block; }}
  .meter i.on {{ background:var(--accent-d); }}
  .desc {{ font-size:.88rem; margin:.4rem 0; color:var(--ink-2); }}
  .fix {{ margin:.55rem 0 .3rem; padding:.6rem .8rem; background:var(--soft); border-left:3px solid var(--accent);
          border-radius:0 5px 5px 0; }}
  .fix span {{ font-size:.76rem; font-weight:700; display:block; margin-bottom:.15rem; color:var(--accent-d); }}
  .fix p {{ margin:0; font-size:.86rem; }}
  .proof {{ margin-top:.5rem; }}
  .proof > summary {{ cursor:pointer; font-size:.8rem; font-weight:600; color:var(--ink-2); }}
  .loc {{ font-size:.76rem; color:var(--ink-3); font-family:ui-monospace,monospace; margin:.4rem 0 0; word-break:break-all; }}
  pre {{ background:#020a19; color:#dfe4ea; padding:.6rem .8rem; border-radius:4px; overflow-x:auto;
         font-size:.75rem; white-space:pre-wrap; word-break:break-word; margin:.4rem 0 0; }}
  .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:1rem; margin:1rem 0; }}
  .card {{ border:1px solid var(--line-2); border-radius:7px; padding:1rem 1.1rem; }}
  .card h3 {{ margin:.1rem 0 .7rem; font-size:.95rem; }}
  .bar-row {{ display:grid; grid-template-columns:150px 1fr 32px; gap:.5rem; align-items:center; margin:.28rem 0; font-size:.82rem; }}
  .bar-track {{ background:var(--line); border-radius:3px; height:13px; overflow:hidden; }}
  .bar-fill {{ display:block; height:100%; border-radius:3px; }}
  .bar-val {{ text-align:right; font-variant-numeric:tabular-nums; font-weight:600; }}
  .owasp-grid {{ display:grid; grid-template-columns:repeat(5,1fr); gap:.35rem; }}
  .owasp-cell {{ border-radius:4px; padding:.5rem; min-height:70px; display:flex; flex-direction:column;
                 position:relative; font-size:.62rem; border:1px solid var(--line); }}
  .owasp-cell b {{ font-size:.82rem; }}
  .owasp-cell span {{ line-height:1.15; margin-top:2px; }}
  .owasp-cell em {{ position:absolute; top:.3rem; right:.4rem; font-size:1rem; font-weight:800; font-style:normal; }}
  ul.top {{ list-style:none; padding:0; margin:0; }}
  ul.top li {{ padding:.3rem 0; font-size:.85rem; border-bottom:1px solid var(--line); }}
  ul.top .dot {{ display:inline-block; width:9px; height:9px; border-radius:2px; margin-right:.45rem; }}
  ul.top .src {{ color:var(--ink-3); font-size:.78rem; }}
  .ok {{ color:#166534; font-weight:600; }}
  footer {{ margin-top:2.5rem; padding-top:1rem; border-top:1px solid var(--line-2); color:var(--ink-3); font-size:.78rem; }}
  @media print {{ .btn {{ display:none; }} body {{ max-width:none; }} .finding, .group, .hero, .card {{ break-inside:avoid; }}
                  .proof[open] pre, pre {{ white-space:pre-wrap; }} details.proof {{ }} }}
  @media (max-width:720px) {{ .hero,.grid2 {{ grid-template-columns:1fr; }} .owasp-grid {{ grid-template-columns:repeat(2,1fr); }} }}
</style></head>
<body>
  <header class="top">
    <div>
      <h1>Rapport d'analyse de sécurité</h1>
      <p class="meta">Cible : <b>{_e(scan_data['target'])}</b> ({_e(scan_data.get('ip',''))})
         · Généré le {gen}</p>
      <p class="meta">Attaques : {_e(', '.join(scan_data.get('modules_run', [])) or 'aucune')}
         · Durée : {scan_data.get('duration','?')} s</p>
    </div>
    <button class="btn" onclick="window.print()">Imprimer / PDF</button>
  </header>

  <div class="hero">
    {_gauge(score, score_color, risk.get('grade','?'), risk.get('level',''))}
    <div>
      <div class="score-line">Score de risque <b>{score:g}</b> / 100</div>
      <div class="score-caption" style="color:{score_color}">{_e(risk.get('grade','?'))} · {_e(risk.get('level',''))}</div>
      <div class="kpis">
        <div class="kpi"><b>{total_vuln}</b><span>vulnérabilités</span></div>
        <div class="kpi"><b>{risk.get('owasp_covered',0)}/10</b><span>catégories OWASP</span></div>
        <div class="kpi"><b>{counts.get('critical',0)+counts.get('high',0)}</b><span>critiques + élevées</span></div>
      </div>
      {ctx_html}
    </div>
  </div>

  <div class="triage">{triage}</div>

  <h2 class="sec">Vulnérabilités par priorité</h2>
  <p class="sec-hint">Classées de la plus grave à la moins grave. Pour chacune : l'urgence, la facilité
     de correction, la remédiation recommandée, puis la preuve technique (repliée).</p>
  {groups_html}

  <h2 class="sec">Analyse par référentiel</h2>
  <div class="grid2">
    <div class="card"><h3>OWASP Top 10 (2025)</h3>{_owasp_grid(risk.get('by_owasp', {}))}</div>
    <div class="card">
      {_bars('Répartition par gravité', {SEVERITY_LABEL[s]: counts.get(s,0) for s in SEVERITY_ORDER if counts.get(s,0)}, {SEVERITY_LABEL[s]: SEVERITY_COLOR[s] for s in SEVERITY_ORDER})}
      {_bars('Impact CIA (Confidentialité / Intégrité / Disponibilité)', {'Confidentialité':cia.get('C',0),'Intégrité':cia.get('I',0),'Disponibilité':cia.get('A',0)}, {'Confidentialité':BRAND_DARK,'Intégrité':BRAND_DARK,'Disponibilité':BRAND_DARK})}
    </div>
  </div>
  <div class="grid2">
    <div class="card">{_bars('Menaces STRIDE', risk.get('by_stride', {}), {k:BRAND_DARK for k in risk.get('by_stride', {})})}</div>
    <div class="card"><h3>Principaux risques</h3><ul class="top">{top or '<li>Aucun</li>'}</ul></div>
  </div>

  <footer>
    Outil de simulation d'attaques, Projet Sécurité Logicielle, ISEP 2026-2027.<br>
    Référentiels : OWASP Top 10 (2025), CWE (MITRE), STRIDE, CIA, CVSS.
    Usage autorisé uniquement sur des cibles dont vous avez la permission de test.
  </footer>
</body></html>"""


# ==========================================================================
# Export PDF « maison » (vrai fichier .pdf, sans dépendance — voir pdfwriter)
# ==========================================================================
def save_pdf(scan_data: dict, out_dir="reports") -> str:
    """Génère le rapport en PDF et renvoie le chemin du fichier écrit."""
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"scan_{stamp}.pdf")
    with open(path, "wb") as f:               # mode binaire : c'est des octets
        f.write(render_pdf(scan_data))
    return path


def _hex_rgb(h, default=(0.2, 0.2, 0.2)):
    """Convertit '#rrggbb' en (r, g, b) 0..1."""
    try:
        h = h.lstrip("#")
        return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    except Exception:
        return default


def render_pdf(scan_data: dict) -> bytes:
    """Construit le PDF du rapport à partir des mêmes données que le HTML."""
    risk = scan_data.get("risk", {})
    counts = risk.get("by_severity", {})
    gen = datetime.now().strftime("%d/%m/%Y a %H:%M")
    color = _hex_rgb(_grade_color(risk))

    pdf = pdfwriter.PDF(doc_title=f"Rapport securite - {scan_data.get('target','')}")
    pdf.header_band(
        "Rapport d'analyse de securite",
        [f"Cible : {scan_data.get('target','?')} ({scan_data.get('ip','')})  .  genere le {gen}",
         f"Attaques : {', '.join(scan_data.get('modules_run', [])) or '-'}  .  duree {scan_data.get('duration','?')} s"],
    )

    # --- Hero : score + KPI, puis triage chiffré (sans pastille) ---
    kpis = [
        (risk.get("vulnerabilities", 0), "vulnerabilites"),
        (f"{risk.get('owasp_covered',0)}/10", "categories OWASP"),
        (counts.get("critical", 0) + counts.get("high", 0), "critiques + elevees"),
    ]
    pdf.hero(risk.get("score", 0), risk.get("grade", "?"), risk.get("level", ""), color, kpis)
    triage_cells = [(counts.get(s, 0), SEVERITY_GROUP[s], pdfwriter_rgb(s))
                    for s in SEVERITY_ORDER if s != "info"]
    pdf.triage(triage_cells)

    # --- Vulnérabilités par priorité (le cœur du rapport) ---
    flat, errors = [], []
    for module in scan_data.get("results", []):
        if module.get("error"):
            errors.append(module)
        for f in module.get("findings", []):
            flat.append((f, module["module_name"]))

    pdf.heading("Vulnerabilites par priorite")
    if not flat and not errors:
        pdf.paragraph("Aucune vulnerabilite detectee sur la cible.", color=pdfwriter.GREEN)
    for sev in SEVERITY_ORDER:
        items = [(f, m) for (f, m) in flat if f["severity"] == sev]
        if not items:
            continue
        items.sort(key=lambda t: -(t[0].get("cvss") or 0))
        pdf.subheading(f"{SEVERITY_GROUP[sev]}", right=f"{len(items)} resultat(s)")
        for f, module_name in items:
            # ligne de signaux : urgence, facilité de correction, référentiels, source
            sig = []
            if URGENCY_LABEL.get(sev):
                sig.append(f"Urgence {URGENCY_LABEL[sev]}")
            if f.get("effort"):
                sig.append(f"Correctif {EFFORT_LABEL.get(f['effort'], f['effort'])}")
            if f.get("owasp"):
                sig.append(f["owasp"] + (f" {f['owasp_name']}" if f.get("owasp_name") else ""))
            if f.get("cwe"):
                sig.append(str(f["cwe"]))
            if module_name:
                sig.append(module_name)
            url = f.get("url", "")
            if url and f.get("parameter"):
                url += f"   (parametre : {f['parameter']})"
            evidence = str(f.get("evidence", ""))
            if len(evidence) > 700:
                evidence = evidence[:700] + " [...]"
            pdf.finding(
                SEVERITY_LABEL.get(sev, sev).upper(), pdfwriter_rgb(sev),
                f.get("title", ""), f"CVSS {f['cvss']}" if f.get("cvss") else "",
                "     ".join(sig), url, f.get("description", ""), evidence,
                f.get("recommendation", ""),
            )
    for module in errors:
        pdf.subheading(module["module_name"], right="echec")
        pdf.paragraph(f"Erreur : {module['error']}", size=9, color=(0.75, 0.22, 0.17))

    # --- Analyse par référentiel (synthèse pour la soutenance) ---
    pdf.heading("Analyse par referentiel")
    if any(counts.get(s) for s in SEVERITY_ORDER):
        mx = max(counts.get(s, 0) for s in SEVERITY_ORDER) or 1
        pdf.subheading("Repartition par gravite")
        pdf.bars([(SEVERITY_LABEL[s], counts[s], mx, pdfwriter_rgb(s))
                  for s in SEVERITY_ORDER if counts.get(s)])

    cia = risk.get("by_cia", {})
    if any(cia.values()):
        mx = max(cia.values()) or 1
        pdf.subheading("Impact CIA (Confidentialite / Integrite / Disponibilite)")
        pdf.bars([(lab, cia.get(k, 0), mx, pdfwriter.INK)
                  for k, lab in (("C", "Confidentialite"), ("I", "Integrite"), ("A", "Disponibilite"))])

    stride = risk.get("by_stride", {})
    if stride:
        mx = max(stride.values()) or 1
        pdf.subheading("Menaces STRIDE")
        pdf.bars([(k, v, mx, pdfwriter.INK) for k, v in stride.items()])

    return pdf.output()


def pdfwriter_rgb(severity: str):
    """Couleur de gravité en RGB 0..1 pour le PDF (voir SEVERITY_RGB)."""
    return SEVERITY_RGB.get(severity, (0.2, 0.2, 0.2))
