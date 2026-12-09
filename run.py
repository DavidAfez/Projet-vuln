"""
Point d'entrée unique.

  python run.py

Lance la GUI web sur http://127.0.0.1:8000
(Pour tester : lancer d'abord la cible vulnérable dans un autre terminal :
   python test_target/vulnerable_app.py )

Le port de la GUI peut être changé avec la variable d'environnement AAS_GUI_PORT.
"""

from gui.app import app, GUI_PORT

if __name__ == "__main__":
    print(f"Auto Attacks Simulation — GUI sur http://127.0.0.1:{GUI_PORT}")
    print("Pensez à lancer la cible : python test_target/vulnerable_app.py")
    app.run(host="127.0.0.1", port=GUI_PORT, debug=False, threaded=True)
