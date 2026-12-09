"""
Module d'audit TLS / SSL.

Beaucoup d'outils de scan testent la couche réseau et la couche web, mais
oublient la couche transport (le chiffrement lui-même). C'est pourtant là que
se jouent des failles classiques de l'OWASP A04 (Cryptographic Failures) :
certificat expiré ou auto-signé, protocoles obsolètes encore acceptés
(SSLv3, TLS 1.0/1.1), suites de chiffrement faibles, absence de HTTPS ou de
HSTS.

Ce module s'appuie sur core/tlsprobe.py (handshake codé à la main avec le
module `ssl` de la stdlib, pas d'outil externe type sslscan/testssl).

Enchaînement : il réutilise les ports ouverts trouvés par port_scanner (via le
contexte partagé) pour savoir où tenter un handshake TLS, en plus des ports
HTTPS classiques. S'il est lancé seul, il sonde quand même 443 et 8443.
"""

from core import tlsprobe
from core.context import get_context
from core.module_base import AttackModule
from core.taxonomy import vuln, info

# Ports à sonder par défaut, en plus de ceux découverts par le scan.
DEFAULT_TLS_PORTS = (443, 8443)


class TlsAudit(AttackModule):
    name = "tls_audit"
    description = "Audit TLS/SSL : certificat, versions de protocole, chiffrements faibles, HTTPS/HSTS"
    order = 40                      # après la reconnaissance, avant l'enchaînement
    category = "Chiffrement / TLS"

    def run(self, target, options):
        ctx = get_context(options, target)
        timeout = float(options.get("timeout", 5))
        host = ctx.target
        sni = ctx.hostname or host

        # Quels ports sonder : option explicite, sinon ports ouverts du scan +
        # ports HTTPS classiques, moins les ports de l'outil lui-même.
        candidates = set(DEFAULT_TLS_PORTS)
        if options.get("port"):
            candidates.add(int(options["port"]))
        candidates.update(ctx.open_ports)
        candidates -= set(ctx.excluded_ports)

        findings = []
        tls_ports = []
        for port in sorted(candidates):
            probe = tlsprobe.probe(host, port, sni, timeout)
            if not probe.get("tls"):
                continue
            tls_ports.append(port)
            ctx.log(f"TLS détecté sur le port {port} ({probe['protocol']})")
            findings += self._audit_port(host, port, sni, probe, timeout)

        # Pas de TLS du tout, mais une appli web en clair : c'est un défaut en soi.
        findings += self._check_cleartext(ctx, tls_ports)

        if not findings:
            findings.append(info(
                "Audit TLS : rien à signaler",
                f"Aucun service TLS vulnérable détecté sur {host} "
                f"(ports testés : {', '.join(map(str, sorted(candidates)))})."))
        return findings

    def _audit_port(self, host, port, sni, probe, timeout):
        """Analyse un service TLS déjà confirmé sur un port."""
        out = []
        where = f"{host}:{port}"

        # 1) Certificat : de confiance ? expiré ? auto-signé ? mauvais nom ?
        issue = probe.get("cert_issue")
        if not probe.get("trusted"):
            libelle = {
                "expired": "certificat expiré",
                "self_signed": "certificat auto-signé",
                "hostname": "nom d'hôte du certificat non concordant",
                "untrusted": "certificat non reconnu (autorité inconnue)",
            }.get(issue, "certificat non valide")
            out.append(vuln(
                "weak_tls",
                f"Certificat TLS non valide sur le port {port} ({libelle})",
                description="Le certificat présenté n'est pas vérifiable. Un client ne peut "
                            "pas s'assurer qu'il parle au bon serveur, ce qui ouvre la porte "
                            "aux attaques de l'homme du milieu (MITM).",
                evidence=f"{where} -> {libelle}",
                url=f"https://{where}"))
        elif probe.get("days_left") is not None and probe["days_left"] < 30:
            out.append(vuln(
                "weak_tls",
                f"Certificat TLS proche de l'expiration sur le port {port}",
                description="Un certificat qui expire bientôt provoquera une coupure de "
                            "service et des avertissements de sécurité pour les utilisateurs.",
                evidence=f"{where} -> expire dans {probe['days_left']} jour(s) "
                         f"(le {probe.get('not_after')})",
                url=f"https://{where}"))

        # 2) Suite de chiffrement négociée
        if tlsprobe.weak_cipher(probe.get("cipher", "")):
            out.append(vuln(
                "weak_tls",
                f"Suite de chiffrement faible sur le port {port}",
                description="La suite négociée utilise un algorithme cassé ou déprécié ; "
                            "le trafic chiffré peut être déchiffré ou falsifié.",
                evidence=f"{where} -> {probe['cipher']} ({probe.get('bits')} bits)",
                url=f"https://{where}"))

        # 3) Versions de protocole encore acceptées
        protos = tlsprobe.supported_protocols(host, port, sni, timeout)
        accepted = [p for p, state in protos.items() if state == "accepted"]
        obsolete = [p for p in accepted if p in tlsprobe.OBSOLETE_PROTOCOLS]
        if obsolete:
            out.append(vuln(
                "weak_tls",
                f"Protocole(s) TLS obsolète(s) accepté(s) sur le port {port}",
                description="SSLv3 et TLS 1.0/1.1 présentent des faiblesses connues "
                            "(POODLE, BEAST...). Seuls TLS 1.2 et 1.3 devraient être acceptés.",
                evidence=f"{where} -> accepté : {', '.join(accepted)} "
                         f"(obsolète : {', '.join(obsolete)})",
                url=f"https://{where}"))

        # 4) Récap informatif (toujours utile dans le rapport)
        out.append(info(
            f"Service TLS sur le port {port}",
            f"Protocole négocié : {probe.get('protocol')} ; "
            f"suite : {probe.get('cipher')} ; "
            f"certificat {'de confiance' if probe.get('trusted') else 'non vérifié'}."))
        return out

    def _check_cleartext(self, ctx, tls_ports):
        """Appli web servie en clair (HTTP) ou HTTPS sans HSTS."""
        out = []
        bases = list(ctx.web_bases or [])
        http_only = [b for b in bases if b.startswith("http://")]
        https = [b for b in bases if b.startswith("https://")]

        if http_only and not https and not tls_ports:
            out.append(vuln(
                "no_https",
                "Application web servie en clair (HTTP sans TLS)",
                description="Tout le trafic (identifiants, cookies de session, données) "
                            "circule en clair et peut être intercepté sur le réseau.",
                evidence="Services en clair : " + ", ".join(http_only)))

        for base in https:
            # base ressemble à https://host:port
            netloc = base.split("//", 1)[1]
            host = netloc.split(":")[0]
            port = int(netloc.split(":")[1]) if ":" in netloc else 443
            value = tlsprobe.hsts_header(host, port, ctx.hostname, timeout=5)
            if value == "":  # joignable mais en-tête absent
                out.append(vuln(
                    "missing_header",
                    "En-tête HSTS (Strict-Transport-Security) manquant",
                    description="Sans HSTS, un attaquant peut forcer la victime à revenir en "
                                "HTTP et intercepter la session (attaque SSL stripping).",
                    evidence=f"{base} ne renvoie pas d'en-tête Strict-Transport-Security",
                    url=base))
        return out
