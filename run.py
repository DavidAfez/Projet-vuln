"""
Point d'entrée unique.

  python run.py

Lance la GUI web sur http://127.0.0.1:8000
(Pour tester : lancer d'abord test_target/vulnerable_app.py dans un autre terminal.)
"""

from gui.app import app

if __name__ == "__main__":
    print("GUI dispo sur http://127.0.0.1:8000")
    app.run(host="127.0.0.1", port=8000, debug=False)
