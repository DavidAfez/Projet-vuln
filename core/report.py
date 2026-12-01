"""
Générateur de rapport.

À partir des résultats bruts du moteur, produit :
  - un rapport JSON (pour archivage / réexploitation)
  - un rapport HTML autonome (pour la démo et le rendu)

Le HTML est volontairement sans dépendance (CSS inline) pour qu'on puisse
l'ouvrir / l'imprimer / le joindre au rapport final sans rien installer.
"""

import json
import os
from datetime import datetime

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#c2410c",
    "low": "#a16207",
    "info": "#1e40af",
}


def save_json(scan_data: dict, out_dir="reports") -> str:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"scan_{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(scan_data, f, indent=2, ensure_ascii=False)
    return path


def _count_by_severity(scan_data: dict) -> dict:
    counts = {k: 0 for k in SEVERITY_ORDER}
    for module in scan_data["results"]:
        for finding in module["findings"]:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return counts


def save_html(scan_data: dict, out_dir="reports") -> str:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(out_dir, f"scan_{stamp}.html")

    counts = _count_by_severity(scan_data)
    total = sum(counts.values())

    # --- en-tête + résumé ---
    rows_summary = "".join(
        f'<span class="badge" style="background:{SEVERITY_COLOR[sev]}">'
        f'{sev.upper()}: {counts[sev]}</span>'
        for sev in SEVERITY_ORDER if counts[sev] > 0
    ) or '<span class="badge" style="background:#166534">Aucune vulnérabilité détectée</span>'

    # --- sections par module ---
    sections = []
    for module in scan_data["results"]:
        findings_html = ""
        if module["error"]:
            findings_html = f'<p class="error">Erreur : {module["error"]}</p>'
        elif not module["findings"]:
            findings_html = '<p class="ok">Rien à signaler.</p>'
        else:
            # tri par gravité décroissante
            ordered = sorted(
                module["findings"],
                key=lambda f: SEVERITY_ORDER.get(f["severity"], 99),
            )
            for f in ordered:
                color = SEVERITY_COLOR.get(f["severity"], "#333")
                findings_html += f"""
                <div class="finding" style="border-left-color:{color}">
                  <div class="finding-head">
                    <span class="sev" style="color:{color}">{f['severity'].upper()}</span>
                    <strong>{f['title']}</strong>
                  </div>
                  {f'<p>{f["description"]}</p>' if f['description'] else ''}
                  {f'<pre>{f["evidence"]}</pre>' if f['evidence'] else ''}
                  {f'<p class="reco"><em>Recommandation :</em> {f["recommendation"]}</p>' if f['recommendation'] else ''}
                </div>"""

        sections.append(f"""
        <section>
          <h2>{module['module_name']}</h2>
          <p class="meta">Cible : {module['target']} &middot;
             {module['started_at']} → {module['finished_at']}</p>
          {findings_html}
        </section>""")

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport d'analyse — {scan_data['target']}</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 900px; margin: 2rem auto;
          padding: 0 1rem; color: #1f2937; }}
  h1 {{ border-bottom: 2px solid #e5e7eb; padding-bottom: .5rem; }}
  .badge {{ display:inline-block; color:#fff; padding:.2rem .6rem; border-radius:4px;
            font-size:.85rem; margin:.2rem .2rem 0 0; }}
  section {{ margin-top: 2rem; }}
  .meta {{ color:#6b7280; font-size:.85rem; }}
  .finding {{ background:#f9fafb; border-left:4px solid; padding:.6rem .9rem;
              margin:.6rem 0; border-radius:0 6px 6px 0; }}
  .finding-head {{ display:flex; gap:.6rem; align-items:center; }}
  .sev {{ font-size:.75rem; font-weight:700; }}
  pre {{ background:#111827; color:#e5e7eb; padding:.6rem; border-radius:6px;
         overflow-x:auto; font-size:.8rem; }}
  .reco {{ color:#065f46; }}
  .ok {{ color:#166534; }}
  .error {{ color:#b91c1c; }}
</style>
</head>
<body>
  <h1>Rapport d'analyse de sécurité</h1>
  <p class="meta">Cible : <strong>{scan_data['target']}</strong> &middot;
     Généré le {datetime.now().strftime('%d/%m/%Y à %H:%M')} &middot;
     {total} résultat(s)</p>
  <div>{rows_summary}</div>
  {''.join(sections)}
  <footer class="meta" style="margin-top:3rem">
    Outil de simulation d'attaques — Projet Sécurité Logicielle ISEP 2026-2027.
    Usage autorisé uniquement sur des cibles dont vous avez la permission de test.
  </footer>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path
