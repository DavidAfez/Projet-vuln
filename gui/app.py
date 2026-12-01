"""
GUI web (Flask).

Trois routes :
  GET  /            -> page avec le champ IP + les cases à cocher des modules
  POST /scan        -> lance le scan, génère les rapports, renvoie les résultats (JSON)
  GET  /reports/... -> télécharge un rapport généré

Volontairement minimale : toute la logique d'attaque est dans core/ et modules/.
La GUI ne fait qu'appeler le moteur et afficher.
"""

import os
import sys

# Permet d'importer core/ et modules/ depuis la racine du projet
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from flask import Flask, render_template, request, jsonify, send_from_directory

from core.engine import Engine
from core import report

app = Flask(__name__)

# On instancie le moteur une fois et on découvre les modules au démarrage.
engine = Engine()
engine.discover("modules")

REPORTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))


@app.route("/")
def index():
    return render_template("index.html", modules=engine.list_modules())


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(force=True)
    target = (data.get("target") or "").strip()
    selected = data.get("modules", [])
    options = data.get("options", {})

    if not target:
        return jsonify({"error": "Adresse cible manquante."}), 400
    if not selected:
        return jsonify({"error": "Aucun module sélectionné."}), 400

    scan_data = engine.run_scan(target, selected, options)

    # Génère les deux rapports et renvoie leurs chemins
    json_path = report.save_json(scan_data, REPORTS_DIR)
    html_path = report.save_html(scan_data, REPORTS_DIR)
    scan_data["report_json"] = os.path.basename(json_path)
    scan_data["report_html"] = os.path.basename(html_path)

    return jsonify(scan_data)


@app.route("/reports/<path:filename>")
def download_report(filename):
    return send_from_directory(REPORTS_DIR, filename)


if __name__ == "__main__":
    # debug=True pour le dev ; à retirer pour la démo finale.
    app.run(host="127.0.0.1", port=8000, debug=True)
