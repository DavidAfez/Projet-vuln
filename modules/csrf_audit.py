"""
Audit CSRF (Cross-Site Request Forgery), SANS outil externe.

Trou laissé par les autres modules :
  - brute_force détecte déjà l'absence de jeton anti-CSRF sur le formulaire de
    CONNEXION (finding `no_csrf_login`, catégorie A07).
  - owasp_scanner vérifie le flag SameSite des cookies, mais ne regarde pas les
    formulaires.
  - Personne n'émet le finding général `csrf` (A01 / CWE-352), pourtant prévu
    dans core/taxonomy.py.

Ce module comble ce trou : il parcourt les formulaires découverts par le
crawler (core/context.py) et signale ceux qui MODIFIENT L'ÉTAT (méthode POST)
mais ne possèdent AUCUN jeton anti-CSRF. Sans jeton ni cookie SameSite, un site
malveillant peut faire exécuter l'action au navigateur d'une victime connectée
(virement, changement d'e-mail, suppression...).

Détection volontairement NON destructive : on ne rejoue pas les formulaires
(pas d'effet de bord sur la cible), on raisonne sur leur structure. C'est le
test « boîte blanche légère » attendu pour un DAST pédagogique.

Choix de périmètre pour éviter tout doublon :
  - formulaires GET            -> ignorés (pas de changement d'état)
  - formulaires avec password  -> ignorés (login/auth = déjà couvert par
                                  brute_force via `no_csrf_login`)
  - reste des formulaires POST -> analysés ici
"""

from core.context import get_context
from core.http import HttpClient
from core.module_base import AttackModule, Severity
from core.taxonomy import vuln, info
from core import webtest     # CSRF_NAMES : regex qui reconnaît un champ de jeton

# Champs qui trahissent une action sensible -> on relève la gravité.
SENSITIVE_FIELDS = (
    "email", "mail", "password", "pass", "role", "admin", "amount", "montant",
    "price", "prix", "iban", "account", "compte", "transfer", "virement",
    "delete", "supprimer", "new_password", "confirm",
)


class CsrfAudit(AttackModule):
    name = "csrf_audit"
    description = ("Audit CSRF : formulaires POST modifiant l'état sans jeton "
                   "anti-CSRF (hors formulaire de connexion, couvert ailleurs)")
    order = 48                         # juste après owasp_scanner (45)
    category = "Web - OWASP"

    def run(self, target, options):
        ctx = get_context(options, target)
        client = HttpClient(timeout=float(options.get("timeout", 6)))
        bases = ctx.get_web_bases(options, client)
        if not bases:
            return [info("Aucune application web à analyser")]

        findings, seen = [], set()
        for base in bases:
            ctx.log(f"Audit CSRF des formulaires sur {base}")
            for form in ctx.get_sitemap(base, client).forms:
                f = self._check_form(form)
                if not f:
                    continue
                # Déduplication : un même formulaire présent sur N pages ne
                # compte qu'une fois (action + champs identiques).
                key = f[1]
                if key in seen:
                    continue
                seen.add(key)
                findings.append(f[0])

        if not findings:
            return [info("Aucun formulaire POST vulnérable au CSRF détecté",
                         description="Tous les formulaires modifiant l'état portent un jeton "
                                     "anti-CSRF, ou aucun formulaire POST exploitable n'a été trouvé.")]
        return findings

    # ------------------------------------------------------------------
    def _check_form(self, form):
        """Renvoie (Finding, clé de dédup) si le formulaire est vulnérable, sinon None."""
        if (form.get("method") or "").lower() != "post":
            return None                         # GET : pas de changement d'état

        inputs = form.get("inputs", [])
        names = [(i.get("name") or "") for i in inputs]

        # Formulaire d'authentification -> déjà traité par brute_force
        if any((i.get("type") or "").lower() == "password" for i in inputs):
            return None

        # Un jeton anti-CSRF est-il présent (par le nom du champ) ?
        if any(webtest.CSRF_NAMES.search(n) for n in names if n):
            return None

        # Formulaire sans aucun champ exploitable -> on laisse tomber
        real = [n for n in names if n]
        if not real:
            return None

        url = form.get("url", "")
        sensitive = [n for n in real if any(s in n.lower() for s in SENSITIVE_FIELDS)]
        sev = Severity.HIGH if sensitive else Severity.MEDIUM

        desc = ("Ce formulaire POST modifie l'état côté serveur mais ne contient aucun jeton "
                "anti-CSRF (champ caché aléatoire). Si le cookie de session n'est pas en "
                "SameSite=Lax/Strict, un site tiers peut forcer le navigateur d'un utilisateur "
                "connecté à soumettre ce formulaire à son insu (CWE-352).")
        if sensitive:
            desc += (f" Action jugée sensible (champs : {', '.join(sensitive)}) : "
                     "l'impact d'un CSRF réussi est élevé.")

        evidence = (f"Formulaire : POST {url}\n"
                    f"Champs : {', '.join(real)}\n"
                    f"Jeton anti-CSRF : ABSENT")

        key = (url, tuple(sorted(real)))
        return vuln("csrf", f"Formulaire POST sans protection CSRF ({url})",
                    description=desc, evidence=evidence, url=url, severity=sev), key
