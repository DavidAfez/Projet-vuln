"""
GUI web (Flask).

Routes :
  GET  /                 -> page : champ IP + cases à cocher des modules
  GET  /api/modules      -> liste des modules (JSON) pour construire le formulaire
  POST /scan             -> lance un scan, renvoie le résultat complet (JSON)
  GET  /scan/stream      -> flux Server-Sent Events : progression EN TEMPS RÉEL
                            (logs, modules démarrés/terminés, findings)
  GET  /api/history      -> historique des analyses (score, gravités, fichiers)
  GET  /reports          -> liste des rapports déjà générés
  GET  /reports/<file>   -> télécharge / ouvre un rapport

Toute la logique d'attaque est dans core/ et modules/. La GUI appelle le
moteur et affiche. Le temps réel passe par SSE (standard, sans websocket ni
dépendance) : le moteur émet des événements via un callback, on les pousse
dans une file, le navigateur les lit au fil de l'eau.
"""

import json
import os
import queue
import sys
import threading
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from flask import Flask, render_template, request, jsonify, send_from_directory, Response

from core.engine import Engine
from core.context import ScanContext
from core import report
from core.taxonomy import TAXONOMY

app = Flask(__name__)
GUI_PORT = int(os.environ.get("AAS_GUI_PORT", "8000"))

# On instancie le moteur une fois et on découvre les modules au démarrage.
# self_ports : on ne scanne jamais l'outil lui-même (sa GUI) quand la cible
# est locale. On n'exclut QUE le port de la GUI, surtout pas celui de la
# cible de test (5000), sinon les modules web n'auraient plus rien à analyser.
engine = Engine(self_ports={GUI_PORT})
engine.discover("modules")

REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
JOBS = {}            # job_id -> {queue, context, result}


# Libellés lisibles pour la GUI uniquement (le nom technique du module reste
# affiché à côté). Un module absent de ce dict garde son nom technique.
MODULE_LABELS = {
    "port_scanner": "Scan de ports",
    "tls_audit": "Audit TLS",
    "web_recon": "Reconnaissance web",
    "injection_scanner": "Injections",
    "owasp_scanner": "Contrôles OWASP",
    "csrf_audit": "Audit CSRF",
    "brute_force": "Force brute",
    "auth_chain": "Enchaînement d'accès",
    "dos_stress": "Stress DoS",
}

# Icône (clé SVG du template) par catégorie de module.
CATEGORY_ICON = {
    "Réseau": "network",
    "Reconnaissance": "recon",
    "Web - OWASP": "web",
    "Authentification": "key",
    "Enchaînement": "chain",
    "Résilience": "pulse",
}


# Fiche détaillée de chaque attaque, affichée quand on clique sur sa tuile.
# how : ce que fait le module ; impact : effet sur la cible ; detects : les
# identifiants de vulnérabilité (core/taxonomy.py) qu'il peut remonter.
MODULE_INFO = {
    "port_scanner": {
        "how": "Ouvre des connexions TCP sur chaque port (scan multithreadé) et envoie des sondes UDP, "
               "puis lit les bannières pour identifier le service et sa version. Les versions sont "
               "comparées à une base locale de CVE.",
        "impact": "Active, peu intrusive",
        "detects": ["risky_port", "cleartext_protocol", "default_service", "vulnerable_component", "outdated_component"],
    },
    "tls_audit": {
        "how": "Négocie une poignée de main TLS pour chaque version du protocole, lit le certificat "
               "(expiration, signature, taille de clé) et relève les suites de chiffrement acceptées.",
        "impact": "Passive",
        "detects": ["weak_tls", "no_https"],
    },
    "web_recon": {
        "how": "Parcourt le site (crawl), identifie le serveur et les frameworks, cherche les fichiers "
               "sensibles exposés (.git, .env, sauvegardes) et les composants obsolètes.",
        "impact": "Active, non destructive",
        "detects": ["sensitive_file", "directory_listing", "debug_enabled", "info_disclosure",
                    "cleartext_secret", "missing_sri", "vulnerable_component", "outdated_component"],
    },
    "injection_scanner": {
        "how": "Injecte des charges dans chaque paramètre découvert (URL, formulaires, POST) et analyse "
               "les réponses : erreurs SQL, réflexion du contenu, délais anormaux, sortie de commandes.",
        "impact": "Intrusive",
        "detects": ["sqli", "sqli_auth_bypass", "xss_reflected", "xss_stored", "cmd_injection",
                    "ssti", "path_traversal", "xxe"],
    },
    "owasp_scanner": {
        "how": "Contrôle la configuration et la logique de l'application : en-têtes de sécurité, CORS, "
               "cookies, méthodes HTTP, redirections, SSRF, jetons JWT et accès directs aux objets.",
        "impact": "Active",
        "detects": ["idor", "privesc_cookie", "unsafe_http_method", "open_redirect", "ssrf", "cors",
                    "missing_csp", "insecure_cookie", "jwt_none", "jwt_weak_secret", "predictable_session",
                    "verbose_error", "trace_enabled", "no_https", "business_logic"],
    },
    "csrf_audit": {
        "how": "Repère les formulaires POST qui modifient l'état de l'application et vérifie qu'un jeton "
               "anti-CSRF est présent et réellement contrôlé par le serveur.",
        "impact": "Passive",
        "detects": ["csrf"],
    },
    "brute_force": {
        "how": "Attaque par dictionnaire sur le formulaire de connexion, mesure la limitation de débit, "
               "détecte l'énumération des comptes et casse les hash de mots de passe récupérés.",
        "impact": "Intrusive (nombreuses requêtes)",
        "detects": ["weak_credentials", "no_rate_limit", "user_enumeration", "weak_hash", "no_csrf_login"],
    },
    "auth_chain": {
        "how": "Réutilise les identifiants trouvés par les autres attaques pour se connecter, puis teste "
               "la zone authentifiée. Plus efficace avec Force brute et Injections dans la même analyse.",
        "impact": "Active",
        "detects": ["idor", "predictable_session"],
    },
    "dos_stress": {
        "how": "Flood HTTP et Slowloris écrits à la main, avec mesure de la dégradation du temps de "
               "réponse. À réserver à la cible de lab.",
        "impact": "Destructive",
        "detects": ["dos_flood", "dos_slowloris"],
    },
}

# Nom lisible de chaque vulnérabilité de la taxonomie (affichage GUI).
VULN_LABELS = {
    "sqli": "Injection SQL", "sqli_auth_bypass": "Contournement d'authentification par SQLi",
    "xss_reflected": "XSS réfléchi", "xss_stored": "XSS stocké", "cmd_injection": "Injection de commande OS",
    "ssti": "Injection de template (SSTI)", "path_traversal": "Path traversal", "xxe": "XXE",
    "idor": "Accès direct à un objet (IDOR)", "missing_auth": "Authentification manquante",
    "privesc_cookie": "Élévation de privilèges par cookie", "unsafe_http_method": "Méthode HTTP dangereuse",
    "open_redirect": "Redirection ouverte", "ssrf": "SSRF", "csrf": "CSRF", "cors": "CORS permissif",
    "missing_header": "En-tête de sécurité manquant", "missing_csp": "CSP absente",
    "verbose_error": "Message d'erreur verbeux", "info_disclosure": "Fuite d'information",
    "sensitive_file": "Fichier sensible exposé", "directory_listing": "Listing de répertoire",
    "debug_enabled": "Mode debug actif", "trace_enabled": "Méthode TRACE active",
    "default_service": "Service par défaut exposé", "vulnerable_component": "Composant avec CVE connue",
    "outdated_component": "Composant obsolète", "no_https": "Absence de HTTPS", "weak_tls": "TLS faible",
    "weak_hash": "Hash de mot de passe faible", "jwt_none": "JWT accepté sans signature",
    "jwt_weak_secret": "Secret JWT faible", "insecure_cookie": "Cookie sans attributs de sécurité",
    "predictable_session": "Session prévisible", "cleartext_secret": "Secret en clair",
    "weak_credentials": "Identifiants faibles", "default_credentials": "Identifiants par défaut",
    "no_rate_limit": "Pas de limitation de tentatives", "user_enumeration": "Énumération des comptes",
    "no_csrf_login": "Connexion sans jeton CSRF", "session_fixation": "Fixation de session",
    "missing_sri": "Intégrité des scripts (SRI) absente", "business_logic": "Faille de logique métier",
    "dos_flood": "Saturation par flood HTTP", "dos_slowloris": "Épuisement par Slowloris",
    "risky_port": "Port à risque ouvert", "cleartext_protocol": "Protocole en clair",
}


def _detects(ids):
    """Vulnérabilités détectables : nom, gravité et OWASP lus dans la taxonomie."""
    out = []
    for vid in ids:
        row = TAXONOMY.get(vid)
        if not row:
            continue
        sev, owasp = row[0], row[1]
        out.append({"id": vid, "label": VULN_LABELS.get(vid, vid),
                    "severity": getattr(sev, "value", str(sev)), "owasp": owasp})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(out, key=lambda d: order.get(d["severity"], 9))


def _modules_for_gui():
    """Modules dans l'ordre d'exécution, enrichis d'un libellé, d'une icône et
    de leur fiche détaillée (affichée au clic dans la GUI)."""
    out = []
    for m in engine.list_modules():
        cat = m.get("category") or "Autres"
        info = MODULE_INFO.get(m["name"], {})
        out.append({**m, "category": cat,
                    "label": MODULE_LABELS.get(m["name"], m["name"]),
                    "icon": CATEGORY_ICON.get(cat, "web"),
                    "how": info.get("how", m.get("description", "")),
                    "impact": info.get("impact", ""),
                    "detects": _detects(info.get("detects", []))})
    return out


def _asset_version():
    """Version des fichiers statiques (date de modif) : évite qu'un navigateur
    garde en cache un ancien style.css / app.js après une mise à jour."""
    static = os.path.join(os.path.dirname(__file__), "static")
    try:
        return str(int(max(os.path.getmtime(os.path.join(static, f)) for f in os.listdir(static))))
    except (OSError, ValueError):
        return "0"


@app.context_processor
def _inject_asset_version():
    return {"asset_v": _asset_version()}


@app.route("/")
def index():
    return render_template("index.html", modules=_modules_for_gui())


@app.route("/api/modules")
def api_modules():
    return jsonify(engine.list_modules())


def _run_job(job_id, target, selected, options):
    job = JOBS[job_id]
    q = job["queue"]
    ctx = ScanContext(target, log_callback=lambda m, l="info": q.put(
        {"type": "log", "level": l, "message": m}))
    job["context"] = ctx

    def on_event(ev):
        q.put(ev)
    try:
        data = engine.run_scan(target, selected, options, on_event=on_event, context=ctx)
        json_path = report.save_json(data, REPORTS_DIR)
        html_path = report.save_html(data, REPORTS_DIR)
        data["report_json"] = os.path.basename(json_path)
        data["report_html"] = os.path.basename(html_path)
        data["report_pdf"] = os.path.basename(report.save_pdf(data, REPORTS_DIR))
        job["result"] = data
        q.put({"type": "done", "result": data})
    except Exception as exc:
        import traceback
        q.put({"type": "error", "message": f"{type(exc).__name__}: {exc}",
               "trace": traceback.format_exc()})
    finally:
        q.put(None)   # sentinelle de fin de flux


@app.route("/scan", methods=["POST"])
def scan():
    """Lancement synchrone (compat) : attend la fin et renvoie le résultat."""
    data = request.get_json(force=True)
    target = (data.get("target") or "").strip()
    selected = data.get("modules", [])
    options = data.get("options", {})
    if not target:
        return jsonify({"error": "Adresse cible manquante."}), 400
    if not selected:
        return jsonify({"error": "Aucun module sélectionné."}), 400
    try:
        scan_data = engine.run_scan(target, selected, options)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    scan_data["report_json"] = os.path.basename(report.save_json(scan_data, REPORTS_DIR))
    scan_data["report_html"] = os.path.basename(report.save_html(scan_data, REPORTS_DIR))
    scan_data["report_pdf"] = os.path.basename(report.save_pdf(scan_data, REPORTS_DIR))
    return jsonify(scan_data)


@app.route("/scan/start", methods=["POST"])
def scan_start():
    """Démarre un scan en tâche de fond et renvoie un job_id (pour le SSE)."""
    data = request.get_json(force=True)
    target = (data.get("target") or "").strip()
    selected = data.get("modules", [])
    options = data.get("options", {})
    if not target or not selected:
        return jsonify({"error": "Cible et modules requis."}), 400
    job_id = uuid.uuid4().hex
    JOBS[job_id] = {"queue": queue.Queue(), "context": None, "result": None}
    threading.Thread(target=_run_job, args=(job_id, target, selected, options), daemon=True).start()
    return jsonify({"job_id": job_id})


@app.route("/scan/stream/<job_id>")
def scan_stream(job_id):
    job = JOBS.get(job_id)
    if not job:
        return "unknown job", 404

    def gen():
        q = job["queue"]
        try:
            while True:
                ev = q.get()
                if ev is None:
                    break
                yield f"data: {json.dumps(ev, default=lambda o: sorted(o) if isinstance(o, set) else str(o))}\n\n"
        finally:
            # Purge du job une fois le flux terminé (ou le client déconnecté) :
            # sans ça, JOBS grossit indéfiniment (queue + contexte + résultat).
            JOBS.pop(job_id, None)
    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/scan/cancel/<job_id>", methods=["POST"])
def scan_cancel(job_id):
    job = JOBS.get(job_id)
    if job and job["context"]:
        job["context"].cancelled = True
        return jsonify({"status": "cancelling"})
    return jsonify({"error": "job introuvable"}), 404


@app.route("/reports")
def list_reports():
    os.makedirs(REPORTS_DIR, exist_ok=True)
    files = sorted((f for f in os.listdir(REPORTS_DIR) if f.endswith((".html", ".json", ".pdf"))), reverse=True)
    return jsonify(files)


@app.route("/api/history")
def api_history():
    """Historique des analyses, du plus récent au plus ancien, lu depuis les
    rapports JSON déjà enregistrés. Alimente la vue d'ensemble et la table des
    rapports. Un fichier illisible est ignoré au lieu de casser la page."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    names = set(os.listdir(REPORTS_DIR))
    scans = []
    for f in sorted((n for n in names if n.endswith(".json")), reverse=True):
        try:
            with open(os.path.join(REPORTS_DIR, f), encoding="utf-8") as fh:
                d = json.load(fh)
            r = d.get("risk") or {}
        except (OSError, ValueError, AttributeError):
            continue
        stem = f[:-5]
        scans.append({
            "id": stem,
            "target": d.get("target", ""),
            "date": d.get("started_at", ""),
            "duration": d.get("duration"),
            "modules": d.get("modules_run", []),
            "score": r.get("score", 0),
            "grade": r.get("grade", ""),
            "level": r.get("level", ""),
            "color": r.get("color", ""),
            "vulns": r.get("vulnerabilities", 0),
            "by_severity": r.get("by_severity", {}),
            "owasp_covered": r.get("owasp_covered", 0),
            "json": f,
            "html": stem + ".html" if stem + ".html" in names else None,
            "pdf": stem + ".pdf" if stem + ".pdf" in names else None,
        })
    return jsonify(scans)


@app.route("/reports/<path:filename>")
def download_report(filename):
    # ?dl=1 force le téléchargement (Content-Disposition: attachment) au lieu de
    # laisser le navigateur ouvrir le PDF/JSON dans un onglet. La version web
    # (HTML) reste consultable en ligne par défaut.
    as_attachment = request.args.get("dl") == "1"
    return send_from_directory(REPORTS_DIR, filename, as_attachment=as_attachment)


if __name__ == "__main__":
    # debug=False : le débogueur Werkzeug permet l'exécution de code à distance.
    # On ne l'active jamais, même en lancement direct (cohérent avec run.py).
    app.run(host="127.0.0.1", port=GUI_PORT, debug=False, threaded=True)
