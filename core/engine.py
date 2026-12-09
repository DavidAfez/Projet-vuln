"""
Moteur d'orchestration.

Son rôle :
  - découvrir automatiquement tous les modules d'attaque disponibles
  - les lancer dans un ORDRE LOGIQUE (reconnaissance -> exploitation ->
    post-exploitation -> tests de charge en dernier)
  - leur transmettre un contexte partagé (core/context.py) : c'est ce qui
    permet l'enchaînement d'attaques
  - remonter la progression en temps réel (callback on_event) à la GUI
  - calculer le score de risque global (core/risk.py)

Le point important = la découverte automatique (discover).
Dès qu'un coéquipier ajoute un fichier dans modules/ qui hérite de
AttackModule, il apparaît dans la GUI sans qu'on touche au moteur.

Chaque module peut définir (facultatif, sans toucher à module_base.py) :
  order    : int, position dans la chaîne (défaut 50)
  category : str, pour regrouper dans la GUI
  default  : bool, coché par défaut dans la GUI
  options_schema : liste d'options exposées dans la GUI
"""

import importlib
import inspect
import pkgutil
import socket
import time
from datetime import datetime

from core.context import ScanContext
from core.module_base import AttackModule, ModuleResult
from core import risk

LOCAL_NAMES = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def resolve_target(target: str) -> str:
    """Accepte une IP ou un nom d'hôte ; renvoie l'IP (ou lève ValueError)."""
    target = target.strip()
    for prefix in ("http://", "https://"):
        if target.startswith(prefix):
            target = target[len(prefix):]
    target = target.split("/")[0]
    try:
        return socket.gethostbyname(target)
    except OSError:
        raise ValueError(f"Cible invalide ou introuvable : {target!r}")


class Engine:
    def __init__(self, self_ports=None):
        # dictionnaire { nom_du_module : instance }
        self.modules = {}
        # ports utilisés par l'outil lui-même (GUI) : jamais attaqués
        self.self_ports = set(self_ports or [])

    def discover(self, package_name="modules"):
        """
        Parcourt le dossier `modules/`, importe chaque fichier, et enregistre
        toutes les classes qui héritent de AttackModule.
        Appelé une fois au démarrage.
        """
        package = importlib.import_module(package_name)
        for _, module_name, _ in pkgutil.iter_modules(package.__path__):
            mod = importlib.import_module(f"{package_name}.{module_name}")
            for _, obj in inspect.getmembers(mod, inspect.isclass):
                # on garde uniquement les sous-classes concrètes de AttackModule
                if (issubclass(obj, AttackModule) and obj is not AttackModule
                        and not inspect.isabstract(obj) and obj.__module__ == mod.__name__):
                    instance = obj()
                    self.modules[instance.name] = instance
        return self.list_modules()

    def _ordered(self):
        return sorted(self.modules.values(), key=lambda m: (getattr(m, "order", 50), m.name))

    def list_modules(self):
        """Liste des modules dispo (pour afficher les cases à cocher dans la GUI)."""
        return [
            {"name": m.name, "description": m.description,
             "order": getattr(m, "order", 50),
             "category": getattr(m, "category", "Autres"),
             "default": getattr(m, "default", True),
             "options": getattr(m, "options_schema", [])}
            for m in self._ordered()
        ]

    def run_scan(self, target: str, selected_modules: list, options: dict = None,
                 on_event=None, context: ScanContext = None) -> dict:
        """
        Lance les modules choisis contre la cible.

        target           : IP ou host (ex. "127.0.0.1")
        selected_modules : liste de noms de modules à exécuter
        options          : { nom_module : {ses options} }  (+ "global": {...})
        on_event         : callback(dict) pour suivre le scan en direct

        Renvoie un dict agrégé prêt à être passé au générateur de rapport.
        """
        options = options or {}
        emit = on_event or (lambda e: None)
        started = datetime.now()
        t0 = time.time()

        def log(msg, level="info"):
            emit({"type": "log", "level": level, "message": msg,
                  "time": datetime.now().strftime("%H:%M:%S")})

        ip = resolve_target(target)
        clean_host = target.strip()
        for pfx in ("http://", "https://"):
            if clean_host.startswith(pfx):
                clean_host = clean_host[len(pfx):]
        clean_host = clean_host.split("/")[0].split(":")[0]
        ctx = context or ScanContext(ip, log_callback=log, hostname=clean_host)
        if context is not None and context.hostname == context.target:
            context.hostname = clean_host
        ctx.log_callback = ctx.log_callback or log
        if ip.startswith("127.") or target in LOCAL_NAMES:
            ctx.excluded_ports |= self.self_ports

        global_opts = options.get("global", {})
        to_run = [m for m in self._ordered() if m.name in selected_modules]
        results = []
        log(f"Cible : {target} ({ip}) - {len(to_run)} module(s) dans l'ordre : "
            + " -> ".join(m.name for m in to_run))

        for idx, module in enumerate(to_run):
            if ctx.cancelled:
                log("Scan annulé par l'utilisateur.", "warning")
                break
            emit({"type": "module_start", "module": module.name,
                  "index": idx, "total": len(to_run)})
            log(f"▶ {module.name} : {module.description}")
            module_options = dict(global_opts)
            module_options.update(options.get(module.name, {}))
            module_options["_context"] = ctx
            result: ModuleResult = module.execute(ip, module_options)
            d = result.to_dict()
            results.append(d)
            if result.error:
                log(f"✖ {module.name} a échoué : {result.error}", "error")
            else:
                n = sum(1 for f in d["findings"] if f["severity"] != "info")
                log(f"✔ {module.name} terminé : {len(d['findings'])} résultat(s), "
                    f"{n} vulnérabilité(s)", "success" if n == 0 else "warning")
            emit({"type": "module_done", "module": module.name, "result": d,
                  "index": idx, "total": len(to_run)})

        scan_data = {
            "target": target,
            "ip": ip,
            "modules_run": [m.name for m in to_run],
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": datetime.now().isoformat(timespec="seconds"),
            "duration": round(time.time() - t0, 1),
            "context": ctx.summary(),
            "results": results,
        }
        scan_data["risk"] = risk.compute(scan_data)
        log(f"Score de risque global : {scan_data['risk']['score']}/100 "
            f"(note {scan_data['risk']['grade']} - {scan_data['risk']['level']})", "success")
        return scan_data
