"""
Moteur d'orchestration.

Son rôle :
  - découvrir automatiquement tous les modules d'attaque disponibles
  - lancer ceux que l'utilisateur a sélectionnés contre une cible
  - collecter tous les résultats dans une structure unique

Le point important = la découverte automatique (register_module / discover).
Dès qu'un coéquipier ajoute un fichier dans modules/ qui hérite de
AttackModule, il apparaît dans la GUI sans qu'on touche au moteur.
"""

import pkgutil
import importlib
import inspect

from core.module_base import AttackModule, ModuleResult


class Engine:
    def __init__(self):
        # dictionnaire { nom_du_module : instance }
        self.modules = {}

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
                if issubclass(obj, AttackModule) and obj is not AttackModule:
                    instance = obj()
                    self.modules[instance.name] = instance
        return self.list_modules()

    def list_modules(self):
        """Liste des modules dispo (pour afficher les cases à cocher dans la GUI)."""
        return [
            {"name": m.name, "description": m.description}
            for m in self.modules.values()
        ]

    def run_scan(self, target: str, selected_modules: list, options: dict = None) -> dict:
        """
        Lance les modules choisis contre la cible.

        target           : IP ou host (ex. "127.0.0.1")
        selected_modules : liste de noms de modules à exécuter
        options          : { nom_module : {ses options} }

        Renvoie un dict agrégé prêt à être passé au générateur de rapport.
        """
        options = options or {}
        results = []
        for name in selected_modules:
            module = self.modules.get(name)
            if module is None:
                continue  # module demandé mais introuvable : on ignore
            module_options = options.get(name, {})
            result: ModuleResult = module.execute(target, module_options)
            results.append(result.to_dict())

        return {
            "target": target,
            "modules_run": selected_modules,
            "results": results,
        }
