"""
Score de risque global (0 -> 100) + agrégations par référentiel.

Modèle (simple et justifiable à l'oral) :
  Chaque faille i a une probabilité p_i de mener à une compromission,
  fonction de sa gravité. En supposant les failles indépendantes,
  la probabilité qu'AU MOINS UNE soit exploitée vaut :

        P = 1 - Π (1 - p_i)

  Les failles sont d'abord regroupées par cause racine (vuln_id) : la même
  faille répétée sur plusieurs pages compte une seule fois (on garde le p_i
  le plus élevé du groupe).

  Score = 100 x P. Propriétés intéressantes :
    - une seule faille critique suffit à faire monter fortement le score
    - empiler des failles mineures augmente le score, mais avec un rendement
      décroissant (10 en-têtes manquants != 1 injection SQL)
    - borné entre 0 et 100

  Si le Finding porte un score CVSS (VulnFinding), p_i en est dérivé
  ((cvss/10)^3 x 0.6), sinon on part de la gravité seule.

On renvoie aussi les répartitions par OWASP Top 10 2025, STRIDE et CIA,
utilisées par la GUI et le rapport (lien direct avec le cours).
"""

from core.taxonomy import OWASP_2025, STRIDE

SEV_PROBA = {"critical": 0.55, "high": 0.30, "medium": 0.10, "low": 0.03, "info": 0.0}
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

GRADES = [  # (seuil max, note, niveau, couleur)
    (10, "A", "Faible", "#16a34a"),
    (30, "B", "Modéré", "#65a30d"),
    (55, "C", "Élevé", "#d97706"),
    (80, "D", "Très élevé", "#dc2626"),
    (101, "E", "Critique", "#7f1d1d"),
]


def _proba(f: dict) -> float:
    sev = f.get("severity", "info")
    if sev == "info":
        return 0.0
    cvss = f.get("cvss") or 0
    if cvss:
        return min(0.6, (cvss / 10) ** 3 * 0.6)
    return SEV_PROBA.get(sev, 0)


def all_findings(scan_data: dict):
    for module in scan_data.get("results", []):
        for f in module.get("findings", []):
            yield module["module_name"], f


def root_cause_probas(scan_data: dict) -> dict:
    """
    Regroupe les failles par CAUSE RACINE (vuln_id) et garde la probabilité
    maximale de chaque groupe. Une même erreur de configuration répétée sur
    20 pages (ex. en-tête manquant) ne compte qu'une fois : sinon le score
    mesurerait la taille du site plutôt que son niveau de risque.
    """
    groups = {}
    for _, f in all_findings(scan_data):
        p = _proba(f)
        if p <= 0:
            continue
        key = f.get("vuln_id") or f.get("title", "")
        groups[key] = max(groups.get(key, 0.0), p)
    return groups


def compute(scan_data: dict) -> dict:
    remaining = 1.0
    for p in root_cause_probas(scan_data).values():
        remaining *= (1 - p)
    by_sev = {k: 0 for k in SEV_RANK}
    by_owasp = {k: {"name": v, "count": 0, "max": "none"} for k, v in OWASP_2025.items()}
    by_stride = {k: 0 for k in STRIDE}
    by_cia = {"C": 0, "I": 0, "A": 0}
    ranked = []

    for module_name, f in all_findings(scan_data):
        sev = f.get("severity", "info")
        by_sev[sev] = by_sev.get(sev, 0) + 1

        if sev == "info":
            continue
        ow = f.get("owasp")
        if ow in by_owasp:
            entry = by_owasp[ow]
            entry["count"] += 1
            if entry["max"] == "none" or SEV_RANK[sev] > SEV_RANK[entry["max"]]:
                entry["max"] = sev
        for letter in f.get("stride", ""):
            if letter in by_stride:
                by_stride[letter] += 1
        for letter in f.get("cia", ""):
            if letter in by_cia:
                by_cia[letter] += 1
        ranked.append((SEV_RANK[sev], f.get("cvss", 0), f.get("dread", 0), module_name, f))

    score = round(100 * (1 - remaining), 1)
    grade = next(g for g in GRADES if score < g[0])
    ranked.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)

    return {
        "score": score,
        "grade": grade[1],
        "level": grade[2],
        "color": grade[3],
        "by_severity": by_sev,
        "by_owasp": by_owasp,
        "owasp_covered": sum(1 for v in by_owasp.values() if v["count"]),
        "by_stride": {f"{k} - {STRIDE[k]}": v for k, v in by_stride.items()},
        "by_cia": by_cia,
        "vulnerabilities": sum(v for k, v in by_sev.items() if k != "info"),
        "top": [{"module": m, "title": f.get("title", ""), "severity": f.get("severity", "info"),
                 "cvss": f.get("cvss", 0)} for _, _, _, m, f in ranked[:10]],
    }
