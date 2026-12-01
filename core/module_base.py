"""
Classe de base pour tous les modules d'attaque.

Idée : chaque attaque (scan de ports, brute force, OWASP...) hérite de
AttackModule et implémente run(). Le moteur (engine.py) découvre et exécute
tous les modules de la même façon, sans savoir ce qu'ils font en détail.
C'est ce qui permet à 5-6 personnes de travailler chacune sur son module
sans se marcher dessus : il suffit de respecter ce contrat.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime


class Severity(str, Enum):
    """Niveau de gravité d'un résultat (sert à colorer le rapport/GUI)."""
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    """
    Un 'finding' = une chose trouvée par un module.
    Exemples : 'port 22 ouvert', 'mot de passe admin/admin trouvé',
    'formulaire vulnérable à l'injection SQL'.
    Tous les modules produisent des Finding -> rapport uniforme.
    """
    title: str                       # résumé court
    severity: Severity               # gravité
    description: str = ""            # détail / preuve
    evidence: str = ""              # requête envoyée, réponse reçue, etc.
    recommendation: str = ""        # comment corriger

    def to_dict(self):
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class ModuleResult:
    """Ce que renvoie un module après son exécution : des findings + des métadonnées."""
    module_name: str
    target: str
    findings: list = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    error: str = ""                 # rempli si le module a planté

    def to_dict(self):
        return {
            "module_name": self.module_name,
            "target": self.target,
            "findings": [f.to_dict() for f in self.findings],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error": self.error,
        }


class AttackModule(ABC):
    """
    Contrat que chaque module doit respecter.

    Pour créer un nouveau module :
      1. hériter de AttackModule
      2. définir name et description
      3. implémenter run(self, target, options) -> liste de Finding

    Le moteur s'occupe du reste (timing, gestion d'erreur, agrégation).
    """

    # À surcharger dans chaque module
    name: str = "unnamed"
    description: str = ""

    @abstractmethod
    def run(self, target: str, options: dict) -> list:
        """
        Exécute l'attaque contre `target` (une IP ou un host:port).
        `options` : paramètres propres au module (plage de ports, wordlist...).
        Doit renvoyer une liste de Finding.
        """
        raise NotImplementedError

    # Méthode utilitaire appelée par le moteur : enveloppe run() avec
    # le chronométrage et la capture d'erreur, pour ne pas dupliquer ce code
    # dans chaque module.
    def execute(self, target: str, options: dict) -> ModuleResult:
        result = ModuleResult(module_name=self.name, target=target)
        result.started_at = datetime.now().isoformat(timespec="seconds")
        try:
            result.findings = self.run(target, options or {})
        except Exception as exc:  # un module qui plante ne doit pas tuer tout le scan
            result.error = f"{type(exc).__name__}: {exc}"
        result.finished_at = datetime.now().isoformat(timespec="seconds")
        return result
