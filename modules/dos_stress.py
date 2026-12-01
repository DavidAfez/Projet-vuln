"""
MODULE À COMPLÉTER — squelette fourni.

Test de résistance (stress / DoS) — À N'UTILISER QUE SUR VOTRE CIBLE DE LAB
(l'app vulnérable fournie, en localhost). Lancer ça sur un serveur tiers est
illégal et hors sujet pour le projet.

Principe :
  On envoie un grand nombre de requêtes en parallèle et on mesure si le
  temps de réponse se dégrade / si le serveur cesse de répondre. Ça révèle
  l'absence de protection (rate limiting, timeouts, file d'attente).

Le but du projet N'EST PAS de mettre à genoux une machine, mais de mesurer
et rapporter un comportement. On garde donc des volumes raisonnables et un
garde-fou "localhost uniquement" par défaut.
"""

import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from core.module_base import AttackModule, Finding, Severity

LOCAL_TARGETS = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}


class DosStress(AttackModule):
    name = "dos_stress"
    description = "Test de charge / résistance DoS (lab uniquement)"

    def _one_request(self, url, timeout):
        start = time.time()
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                resp.read()
            return time.time() - start, True
        except Exception:
            return time.time() - start, False

    def run(self, target: str, options: dict) -> list:
        # Garde-fou : par défaut on refuse les cibles non locales.
        allow_remote = options.get("allow_remote", False)
        if target not in LOCAL_TARGETS and not allow_remote:
            return [Finding(
                title="Test DoS bloqué (cible non locale)",
                severity=Severity.INFO,
                description="Par sécurité, ce module ne tourne que sur localhost. "
                            "Activez 'allow_remote' seulement sur une cible autorisée.",
            )]

        port = options.get("port", 5000)
        path = options.get("path", "/")
        url = f"http://{target}:{port}{path}"
        total = options.get("requests", 500)
        concurrency = options.get("concurrency", 50)
        timeout = options.get("timeout", 3)

        # 1) mesure d'une réponse "au repos" comme référence
        baseline, ok = self._one_request(url, timeout)
        if not ok:
            return [Finding(
                title="Cible injoignable",
                severity=Severity.INFO,
                description=f"{url} ne répond pas avant le test.",
            )]

        # 2) rafale de requêtes concurrentes
        durations, failures = [], 0
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = pool.map(lambda _: self._one_request(url, timeout), range(total))
            for duration, success in results:
                durations.append(duration)
                if not success:
                    failures += 1

        avg = sum(durations) / len(durations) if durations else 0
        fail_rate = failures / total

        # 3) interprétation
        findings = []
        if fail_rate > 0.2 or avg > baseline * 5:
            findings.append(Finding(
                title="Cible sensible à la montée en charge",
                severity=Severity.MEDIUM,
                description=f"{failures}/{total} requêtes échouées, "
                            f"temps moyen {avg:.2f}s (repos : {baseline:.2f}s).",
                recommendation="Mettre en place rate limiting, timeouts, et une "
                               "limite de connexions concurrentes.",
            ))
        else:
            findings.append(Finding(
                title="Cible stable sous charge",
                severity=Severity.INFO,
                description=f"{total} requêtes, {failures} échecs, "
                            f"temps moyen {avg:.2f}s.",
            ))
        return findings
