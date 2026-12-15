"""
GUI web (Flask).

Routes :
  GET  /                 -> page : champ IP + cases à cocher des modules
  GET  /api/modules      -> liste des modules (JSON) pour construire le formulaire
  POST /scan             -> lance un scan, renvoie le résultat complet (JSON)
  GET  /scan/stream      -> flux Server-Sent Events : progression EN TEMPS RÉEL
                            (logs, modules démarrés/terminés, findings)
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


@app.route("/")
def index():
    return render_template("index.html", modules=engine.list_modules())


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


@app.route("/reports/<path:filename>")
def download_report(filename):
    return send_from_directory(REPORTS_DIR, filename)


if __name__ == "__main__":
    # debug=False : le débogueur Werkzeug permet l'exécution de code à distance.
    # On ne l'active jamais, même en lancement direct (cohérent avec run.py).
    app.run(host="127.0.0.1", port=GUI_PORT, debug=False, threaded=True)
