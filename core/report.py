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

# Couleurs de gravité en RGB 0..1 (mêmes teintes que SEVERITY_COLOR, pour le PDF)
SEVERITY_RGB = {
    "critical": (0.498, 0.114, 0.114), "high": (0.863, 0.149, 0.149),
    "medium": (0.851, 0.467, 0.024), "low": (0.792, 0.541, 0.016),
    "info": (0.149, 0.388, 0.922),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLOR = {"critical": "#7f1d1d", "high": "#dc2626", "medium": "#d97706",
                  "low": "#ca8a04", "info": "#2563eb"}
SEVERITY_LABEL = {"critical": "CRITIQUE", "high": "ÉLEVÉ", "medium": "MOYEN",
                  "low": "FAIBLE", "info": "INFO"}


def _e(s):
    return html.escape(str(s))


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
      <circle cx="90" cy="90" r="70" fill="none" stroke="#e5e7eb" stroke-width="16"/>
      <circle cx="90" cy="90" r="70" fill="none" stroke="{color}" stroke-width="16"
        stroke-linecap="round" stroke-dasharray="{c:.1f}" stroke-dashoffset="{off:.1f}"
        transform="rotate(-90 90 90)"/>
      <text x="90" y="82" text-anchor="middle" font-size="40" font-weight="800" fill="{color}">{score:g}</text>
      <text x="90" y="104" text-anchor="middle" font-size="13" fill="#6b7280">/ 100</text>
      <text x="90" y="126" text-anchor="middle" font-size="15" font-weight="700" fill="{color}">{_e(grade)} · {_e(level)}</text>
    </svg>"""


def _bars(title, data, colors=None):
    if not data:
        return ""
    mx = max(data.values()) or 1
    rows = ""
    for i, (label, val) in enumerate(data.items()):
        col = (colors or {}).get(label, "#2563eb")
        w = val / mx * 100
        rows += (f'<div class="bar-row"><span class="bar-lbl">{_e(label)}</span>'
                 f'<span class="bar-track"><span class="bar-fill" style="width:{w:.0f}%;background:{col}"></span></span>'
                 f'<span class="bar-val">{val}</span></div>')
    return f'<div class="chart"><h3>{_e(title)}</h3>{rows}</div>'


def _owasp_grid(by_owasp):
    cells = ""
    for code, info in by_owasp.items():
        sev = info["max"]
        col = SEVERITY_COLOR.get(sev, "#9ca3af") if info["count"] else "#e5e7eb"
        txt = "#fff" if info["count"] else "#9ca3af"
        cells += (f'<div class="owasp-cell" style="background:{col};color:{txt}" '
                  f'title="{_e(info["name"])}">'
                  f'<b>{code}</b><span>{_e(info["name"])}</span>'
                  f'<em>{info["count"] or ""}</em></div>')
    return f'<div class="owasp-grid">{cells}</div>'


def _finding_card(f):
    color = SEVERITY_COLOR.get(f["severity"], "#333")
    tags = ""
    for key, cls in (("owasp", "owasp"), ("cwe", "cwe")):
        if f.get(key):
            label = f["{}".format(key)]
            if key == "owasp" and f.get("owasp_name"):
                label = f'{f["owasp"]} {f["owasp_name"]}'
            tags += f'<span class="tag tag-{cls}">{_e(label)}</span>'
    if f.get("cvss"):
        tags += f'<span class="tag tag-cvss">CVSS {f["cvss"]}</span>'
    if f.get("stride"):
        tags += f'<span class="tag tag-stride">STRIDE {_e(f["stride"])}</span>'
    loc = ""
    if f.get("url"):
        loc = f'<div class="loc">↳ {_e(f["url"])}{" · param. " + _e(f["parameter"]) if f.get("parameter") else ""}</div>'
    return f"""
    <div class="finding" style="border-left-color:{color}">
      <div class="finding-head">
        <span class="sev" style="background:{color}">{SEVERITY_LABEL.get(f['severity'], f['severity'].upper())}</span>
        <strong>{_e(f['title'])}</strong>
      </div>
      <div class="tags">{tags}</div>
      {loc}
      {f'<p>{_e(f["description"])}</p>' if f.get('description') else ''}
      {f'<pre>{_e(f["evidence"])}</pre>' if f.get('evidence') else ''}
      {f'<p class="reco"><b>Recommandation :</b> {_e(f["recommendation"])}</p>' if f.get('recommendation') else ''}
    </div>"""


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

    sev_summary = "".join(
        f'<span class="badge" style="background:{SEVERITY_COLOR[s]}">{SEVERITY_LABEL[s]} : {counts.get(s,0)}</span>'
        for s in SEVERITY_ORDER if counts.get(s, 0)) or \
        '<span class="badge" style="background:#16a34a">Aucune vulnérabilité détectée</span>'

    # top risques
    top = "".join(
        f'<li><span class="dot" style="background:{SEVERITY_COLOR.get(t["severity"],"#333")}"></span>'
        f'{_e(t["title"])} <small>({_e(t["module"])}{" · CVSS " + str(t["cvss"]) if t.get("cvss") else ""})</small></li>'
        for t in risk.get("top", []))

    # sections par module
    sections = ""
    for module in scan_data["results"]:
        if module["error"]:
            body = f'<p class="error">Erreur : {_e(module["error"])}</p>'
        elif not module["findings"]:
            body = '<p class="ok">Rien à signaler.</p>'
        else:
            ordered = sorted(module["findings"], key=lambda x: SEVERITY_ORDER.get(x["severity"], 99))
            body = "".join(_finding_card(f) for f in ordered)
        nb = sum(1 for f in module["findings"] if f["severity"] != "info")
        sections += f"""
        <section class="module">
          <h2>{_e(module['module_name'])} <span class="count">{nb} vuln. · {len(module['findings'])} résultat(s)</span></h2>
          <p class="meta">{_e(module['started_at'])} → {_e(module['finished_at'])}</p>
          {body}
        </section>"""

    ctx = scan_data.get("context", {})
    ctx_html = ""
    if ctx:
        ports = ", ".join(str(p) for p in ctx.get("open_ports", [])) or "aucun"
        webs = ", ".join(ctx.get("web_applications", [])) or "aucune"
        creds = ctx.get("credentials_found", [])
        ctx_html = f"""
        <div class="ctx">
          <div><b>Ports ouverts</b><span>{_e(ports)}</span></div>
          <div><b>Applications web</b><span>{_e(webs)}</span></div>
          <div><b>Accès obtenus</b><span>{_e(', '.join(c['username'] for c in creds)) or 'aucun'}</span></div>
        </div>"""

    cia = risk.get("by_cia", {})
    gen = datetime.now().strftime('%d/%m/%Y à %H:%M')

    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport de sécurité — {_e(scan_data['target'])}</title>
<style>
  :root {{ --ink:#1f2937; --muted:#6b7280; --line:#e5e7eb; --bg:#f9fafb; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:system-ui,-apple-system,Segoe UI,sans-serif; color:var(--ink);
          max-width:1000px; margin:0 auto; padding:1.5rem; line-height:1.5; background:#fff; }}
  header.top {{ display:flex; justify-content:space-between; align-items:flex-start; gap:1rem;
                border-bottom:3px solid var(--line); padding-bottom:1rem; flex-wrap:wrap; }}
  h1 {{ font-size:1.6rem; margin:0 0 .3rem; }}
  .meta {{ color:var(--muted); font-size:.85rem; margin:.2rem 0; }}
  .hero {{ display:grid; grid-template-columns:200px 1fr; gap:1.5rem; align-items:center;
           background:var(--bg); border:1px solid var(--line); border-radius:14px;
           padding:1.2rem; margin:1.2rem 0; }}
  .badge {{ display:inline-block; color:#fff; padding:.25rem .7rem; border-radius:20px;
            font-size:.8rem; font-weight:600; margin:.2rem .3rem .2rem 0; }}
  .kpis {{ display:flex; gap:1rem; flex-wrap:wrap; margin:.6rem 0; }}
  .kpi {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:.5rem .9rem; }}
  .kpi b {{ font-size:1.5rem; display:block; }}
  .kpi span {{ font-size:.75rem; color:var(--muted); }}
  .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:1rem; margin:1rem 0; }}
  .card {{ border:1px solid var(--line); border-radius:12px; padding:1rem; }}
  .card h3 {{ margin:.1rem 0 .7rem; font-size:1rem; }}
  .chart h3 {{ font-size:.95rem; margin:.1rem 0 .6rem; }}
  .bar-row {{ display:grid; grid-template-columns:150px 1fr 32px; gap:.5rem; align-items:center; margin:.25rem 0; font-size:.82rem; }}
  .bar-track {{ background:var(--line); border-radius:6px; height:14px; overflow:hidden; }}
  .bar-fill {{ display:block; height:100%; border-radius:6px; }}
  .bar-val {{ text-align:right; color:var(--muted); font-variant-numeric:tabular-nums; }}
  .owasp-grid {{ display:grid; grid-template-columns:repeat(5,1fr); gap:.4rem; }}
  .owasp-cell {{ border-radius:8px; padding:.5rem; min-height:72px; display:flex; flex-direction:column;
                 position:relative; font-size:.62rem; }}
  .owasp-cell b {{ font-size:.85rem; }}
  .owasp-cell span {{ opacity:.95; line-height:1.15; margin-top:2px; }}
  .owasp-cell em {{ position:absolute; top:.3rem; right:.4rem; font-size:1rem; font-weight:800; font-style:normal; }}
  .ctx {{ display:flex; gap:1rem; flex-wrap:wrap; margin:.6rem 0; }}
  .ctx div {{ background:var(--bg); border:1px solid var(--line); border-radius:10px; padding:.5rem .8rem; font-size:.82rem; }}
  .ctx b {{ display:block; color:var(--muted); font-size:.7rem; text-transform:uppercase; }}
  ul.top {{ list-style:none; padding:0; margin:0; }}
  ul.top li {{ padding:.25rem 0; font-size:.85rem; border-bottom:1px solid var(--line); }}
  ul.top .dot {{ display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:.4rem; }}
  section.module {{ margin-top:1.6rem; }}
  section.module h2 {{ font-size:1.15rem; border-bottom:2px solid var(--line); padding-bottom:.3rem; }}
  .count {{ font-size:.75rem; color:var(--muted); font-weight:400; float:right; margin-top:.3rem; }}
  .finding {{ background:var(--bg); border-left:4px solid; padding:.7rem .9rem; margin:.6rem 0; border-radius:0 8px 8px 0; }}
  .finding-head {{ display:flex; gap:.6rem; align-items:center; }}
  .sev {{ color:#fff; font-size:.65rem; font-weight:700; padding:.15rem .5rem; border-radius:4px; white-space:nowrap; }}
  .tags {{ margin:.4rem 0; }}
  .tag {{ display:inline-block; font-size:.68rem; padding:.1rem .45rem; border-radius:4px; margin:.1rem .2rem .1rem 0; border:1px solid var(--line); }}
  .tag-owasp {{ background:#eef2ff; color:#3730a3; border-color:#c7d2fe; }}
  .tag-cwe {{ background:#f0fdf4; color:#166534; border-color:#bbf7d0; }}
  .tag-cvss {{ background:#fef2f2; color:#991b1b; border-color:#fecaca; }}
  .tag-stride {{ background:#fffbeb; color:#92400e; border-color:#fde68a; }}
  .loc {{ font-size:.75rem; color:var(--muted); font-family:ui-monospace,monospace; }}
  pre {{ background:#0f172a; color:#e2e8f0; padding:.6rem .8rem; border-radius:8px; overflow-x:auto; font-size:.75rem; white-space:pre-wrap; word-break:break-word; }}
  .reco {{ color:#065f46; font-size:.85rem; background:#f0fdf4; padding:.4rem .6rem; border-radius:6px; }}
  .ok {{ color:#166534; }} .error {{ color:#dc2626; }}
  .btn {{ background:#2563eb; color:#fff; border:none; padding:.5rem 1rem; border-radius:8px; cursor:pointer; font-size:.85rem; }}
  footer {{ margin-top:2.5rem; padding-top:1rem; border-top:1px solid var(--line); color:var(--muted); font-size:.78rem; }}
  @media print {{ .btn {{ display:none; }} body {{ max-width:none; }} .finding, section, .hero {{ break-inside:avoid; }} pre {{ white-space:pre-wrap; }} }}
  @media (max-width:720px) {{ .hero,.grid2 {{ grid-template-columns:1fr; }} .owasp-grid {{ grid-template-columns:repeat(2,1fr); }} }}
</style></head>
<body>
  <header class="top">
    <div>
      <h1>Rapport d'analyse de sécurité</h1>
      <p class="meta">Cible : <strong>{_e(scan_data['target'])}</strong>
         ({_e(scan_data.get('ip',''))}) · Généré le {gen}</p>
      <p class="meta">Modules : {_e(', '.join(scan_data.get('modules_run', [])))} · Durée : {scan_data.get('duration','?')} s</p>
    </div>
    <button class="btn" onclick="window.print()">🖨 Exporter en PDF</button>
  </header>

  <div class="hero">
    {_gauge(risk.get('score',0), risk.get('color','#333'), risk.get('grade','?'), risk.get('level',''))}
    <div>
      <h2 style="margin:.1rem 0">Score de risque global</h2>
      <p class="meta">Probabilité qu'au moins une vulnérabilité mène à une compromission, pondérée par la gravité (CVSS).</p>
      <div>{sev_summary}</div>
      <div class="kpis">
        <div class="kpi"><b>{total_vuln}</b><span>vulnérabilités</span></div>
        <div class="kpi"><b>{risk.get('owasp_covered',0)}/10</b><span>catégories OWASP</span></div>
        <div class="kpi"><b>{counts.get('critical',0)+counts.get('high',0)}</b><span>critiques + élevées</span></div>
      </div>
      {ctx_html}
    </div>
  </div>

  <div class="grid2">
    <div class="card"><h3>OWASP Top 10 — 2025</h3>{_owasp_grid(risk.get('by_owasp', {}))}</div>
    <div class="card">
      {_bars('Par gravité', {SEVERITY_LABEL[s]: counts.get(s,0) for s in SEVERITY_ORDER if counts.get(s,0)}, {SEVERITY_LABEL[s]: SEVERITY_COLOR[s] for s in SEVERITY_ORDER})}
      {_bars('Impact CIA (Confidentialité / Intégrité / Disponibilité)', {'Confidentialité':cia.get('C',0),'Intégrité':cia.get('I',0),'Disponibilité':cia.get('A',0)})}
    </div>
  </div>
  <div class="grid2">
    <div class="card">{_bars('Menaces STRIDE', risk.get('by_stride', {}))}</div>
    <div class="card"><h3>Top 10 des risques</h3><ul class="top">{top or '<li>Aucun</li>'}</ul></div>
  </div>

  <h2 style="margin-top:2rem">Détail par module</h2>
  {sections}

  <footer>
    Outil de simulation d'attaques — Projet Sécurité Logicielle, ISEP 2026-2027.<br>
    Référentiels : OWASP Top 10 (2025), CWE (MITRE), STRIDE, CIA/DAD, CVSS.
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
    color = _hex_rgb(risk.get("color", ""))

    pdf = pdfwriter.PDF(doc_title=f"Rapport securite - {scan_data.get('target','')}")
    pdf.header_band(
        "Rapport d'analyse de securite",
        [f"Cible : {scan_data.get('target','?')} ({scan_data.get('ip','')})  -  genere le {gen}",
         f"Modules : {', '.join(scan_data.get('modules_run', [])) or '-'}  -  duree {scan_data.get('duration','?')} s"],
    )

    # --- Hero : score + KPI + puces de gravité ---
    chips = [(f"{SEVERITY_LABEL[s]} {counts[s]}", pdfwriter_rgb(s))
             for s in SEVERITY_ORDER if counts.get(s)]
    if not chips:
        chips = [("Aucune vulnerabilite detectee", pdfwriter.GREEN)]
    kpis = [
        (risk.get("vulnerabilities", 0), "vulnerabilites"),
        (f"{risk.get('owasp_covered',0)}/10", "categories OWASP"),
        (counts.get("critical", 0) + counts.get("high", 0), "critiques + elevees"),
    ]
    pdf.hero(risk.get("score", 0), risk.get("grade", "?"), risk.get("level", ""),
             color, chips, kpis)

    # --- Synthèse des distributions ---
    pdf.heading("Synthese des risques")
    if any(counts.get(s) for s in SEVERITY_ORDER):
        mx = max(counts.get(s, 0) for s in SEVERITY_ORDER) or 1
        pdf.subheading("Repartition par gravite")
        pdf.bars([(SEVERITY_LABEL[s], counts[s], mx, pdfwriter_rgb(s))
                  for s in SEVERITY_ORDER if counts.get(s)])
    else:
        pdf.paragraph("Aucune vulnerabilite detectee sur la cible.", color=pdfwriter.GREEN)

    cia = risk.get("by_cia", {})
    if any(cia.values()):
        mx = max(cia.values()) or 1
        pdf.subheading("Impact CIA (Confidentialite / Integrite / Disponibilite)")
        pdf.bars([(lab, cia.get(k, 0), mx, (0.20, 0.33, 0.62))
                  for k, lab in (("C", "Confidentialite"), ("I", "Integrite"), ("A", "Disponibilite"))])

    stride = risk.get("by_stride", {})
    if stride:
        mx = max(stride.values()) or 1
        pdf.subheading("Menaces STRIDE")
        pdf.bars([(k, v, mx, (0.42, 0.33, 0.12)) for k, v in stride.items()])

    top = risk.get("top", [])
    if top:
        pdf.subheading("Top des risques")
        for t in top:
            extra = f"  (CVSS {t['cvss']})" if t.get("cvss") else ""
            pdf.paragraph(f"- [{t.get('severity','').upper()}] {t.get('title','')}  "
                          f"- {t.get('module','')}{extra}", size=9, gap=1)

    # --- Détail par module (cartes de findings) ---
    pdf.heading("Detail par module")
    for module in scan_data.get("results", []):
        nb = sum(1 for f in module["findings"] if f["severity"] != "info")
        pdf.subheading(module["module_name"],
                       right=f"{nb} vuln. / {len(module['findings'])} resultat(s)")
        if module.get("error"):
            pdf.paragraph(f"Erreur : {module['error']}", size=9, color=(0.86, 0.15, 0.15))
            continue
        if not module["findings"]:
            pdf.paragraph("Rien a signaler.", size=9, color=pdfwriter.GREEN)
            continue
        ordered = sorted(module["findings"], key=lambda x: SEVERITY_ORDER.get(x["severity"], 99))
        for f in ordered:
            sev = f["severity"]
            tags = []
            if f.get("owasp"):
                tags.append("OWASP " + f["owasp"] + (f" {f['owasp_name']}" if f.get("owasp_name") else ""))
            if f.get("cwe"):
                tags.append(str(f["cwe"]))
            if f.get("cvss"):
                tags.append(f"CVSS {f['cvss']}")
            if f.get("stride"):
                tags.append(f"STRIDE {f['stride']}")
            url = f.get("url", "")
            if url and f.get("parameter"):
                url += f"   (parametre : {f['parameter']})"
            evidence = str(f.get("evidence", ""))
            if len(evidence) > 700:
                evidence = evidence[:700] + " [...]"
            pdf.finding(
                SEVERITY_LABEL.get(sev, sev.upper()), pdfwriter_rgb(sev),
                f.get("title", ""), "   ".join(tags), url,
                f.get("description", ""), evidence, f.get("recommendation", ""),
            )

    return pdf.output()


def pdfwriter_rgb(severity: str):
    """Couleur de gravité en RGB 0..1 pour le PDF (voir SEVERITY_RGB)."""
    return SEVERITY_RGB.get(severity, (0.2, 0.2, 0.2))
