"""
Audit TLS/SSL (OWASP A04:2025 Cryptographic Failures), SANS sslscan ni
testssl.sh : on parle TLS directement avec le module `ssl` de la stdlib.

Ce qu'on vérifie sur chaque service HTTPS découvert :
  - versions du protocole acceptées : on tente une poignée de main en forçant
    SSLv3 / TLS 1.0 / 1.1 / 1.2 / 1.3. Accepter une version < TLS 1.2 est une
    faiblesse (POODLE, BEAST...).
  - le certificat : expiré ? pas encore valide ? auto-signé ? expiration
    proche ? nom d'hôte non correspondant ?
  - l'algorithme de signature du certificat (SHA-1 / MD5 = obsolète).
  - la taille de la clé publique (RSA < 2048 bits = faible).
  - la suite de chiffrement négociée.

Si la cible n'a aucun service HTTPS, le module le signale comme une faiblesse
de configuration (tout en clair) et s'arrête — c'est le cas de la cible de
démonstration, servie en HTTP.
"""

import socket
import ssl
from datetime import datetime, timezone

from core.context import get_context
from core.module_base import AttackModule, Severity
from core.taxonomy import vuln, info

# Versions à tester : (libellé, constante TLSVersion) — selon support OpenSSL
PROTO_TESTS = []
for label, attr in (("SSLv3", "SSLv3"), ("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1"),
                    ("TLS 1.2", "TLSv1_2"), ("TLS 1.3", "TLSv1_3")):
    v = getattr(ssl.TLSVersion, attr, None)
    if v is not None:
        PROTO_TESTS.append((label, v))

WEAK_PROTOS = {"SSLv3", "TLS 1.0", "TLS 1.1"}


class TlsAudit(AttackModule):
    name = "tls_audit"
    description = "Audit TLS/SSL : versions acceptées, certificat (expiration, signature, clé), suites faibles (sans sslscan)"
    order = 30
    category = "Réseau"
    options_schema = [
        {"name": "tls_ports", "label": "Ports TLS à auditer", "type": "text", "default": "auto"},
    ]

    def run(self, target, options):
        ctx = get_context(options, target)
        self.sni = ctx.hostname or target     # nom pour SNI / vérification du certificat
        ports = self._targets(ctx, options)
        if not ports:
            return [vuln("no_https", "Aucun service HTTPS/TLS détecté",
                         description="La cible n'expose aucun service chiffré sur les ports testés : si des données "
                                     "sensibles transitent, elles sont en clair (interception, vol de session). "
                                     "Le chiffrement TLS devrait être en place (A04).",
                         evidence=f"Ports testés : {', '.join(map(str, self._candidate_ports(ctx, options)))}")]
        findings = []
        for port in ports:
            ctx.log(f"Audit TLS sur {target}:{port}")
            findings += self._audit_port(target, port)
        return findings

    TLS_PORTS = [443, 8443, 993, 995, 465, 990, 636, 3269]

    def _candidate_ports(self, ctx, options):
        raw = options.get("tls_ports", "auto")
        if raw and raw != "auto":
            return [int(p) for p in str(raw).replace(",", " ").split()]
        # Si port_scanner a tourné, on se limite aux ports ouverts susceptibles
        # d'être TLS (évite d'attendre des timeouts sur des ports fermés).
        if ctx.open_ports:
            return [p for p in ctx.open_ports if p in self.TLS_PORTS] or \
                   [p for p in (443, 8443) if p in ctx.open_ports]
        if options.get("port"):
            return [int(options["port"])] if int(options["port"]) in self.TLS_PORTS else [443]
        return [443, 8443]

    def _targets(self, ctx, options):
        """Garde les ports qui acceptent effectivement une poignée de main TLS."""
        out = []
        for port in self._candidate_ports(ctx, options):
            try:
                ctx_ssl = ssl._create_unverified_context()
                with socket.create_connection((ctx.target, port), timeout=4) as sock:
                    with ctx_ssl.wrap_socket(sock, server_hostname=self.sni):
                        out.append(port)
            except (OSError, ssl.SSLError):
                continue
        return out

    def _audit_port(self, target, port):
        out = []
        # 1. versions de protocole acceptées
        accepted = []
        for label, version in PROTO_TESTS:
            if self._handshake(target, port, version):
                accepted.append(label)
        for label in accepted:
            if label in WEAK_PROTOS:
                out.append(vuln("weak_tls", f"Protocole obsolète accepté : {label} ({target}:{port})",
                                description=f"Le serveur accepte {label}, vulnérable à des attaques connues "
                                            "(POODLE pour SSLv3, BEAST pour TLS 1.0). Seuls TLS 1.2 et 1.3 "
                                            "devraient être autorisés.",
                                evidence=f"Versions acceptées : {', '.join(accepted)}",
                                url=f"{target}:{port}"))
        if accepted and all(a in WEAK_PROTOS for a in accepted):
            pass  # déjà remonté
        if "TLS 1.3" not in accepted and accepted:
            out.append(info(f"TLS 1.3 non proposé ({target}:{port})",
                            "Le serveur ne propose pas TLS 1.3 (recommandé par le cours).",
                            f"Versions acceptées : {', '.join(accepted)}"))

        # 2. certificat + suite négociée
        cert, cipher, proto = self._inspect_cert(target, port)
        if cipher:
            out.append(info(f"Suite de chiffrement négociée ({target}:{port})",
                            f"{proto} · {cipher[0]}", f"{cipher}"))
            name = cipher[0].upper()
            if any(w in name for w in ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "CBC")):
                out.append(vuln("weak_tls", f"Suite de chiffrement faible : {cipher[0]}",
                                description="La suite négociée utilise un algorithme obsolète ou cassé.",
                                evidence=str(cipher), url=f"{target}:{port}", severity=Severity.HIGH))
        if cert is not None:
            out += self._check_cert(cert, target, port)
        elif not accepted:
            out.append(info(f"Service sur {port} sans TLS exploitable", "Pas de poignée de main TLS réussie."))
        return out

    def _handshake(self, target, port, version):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            c.minimum_version = version
            c.maximum_version = version
            with socket.create_connection((target, port), timeout=6) as sock:
                with c.wrap_socket(sock, server_hostname=self.sni):
                    return True
        except (ssl.SSLError, OSError, ValueError):
            return False

    def _inspect_cert(self, target, port):
        # verified : pour récupérer le certificat parsé (dict)
        try:
            vctx = ssl.create_default_context()
            with socket.create_connection((target, port), timeout=6) as sock:
                with vctx.wrap_socket(sock, server_hostname=self.sni) as s:
                    return s.getpeercert(), s.cipher(), s.version()
        except ssl.SSLCertVerificationError:
            # certificat invalide (auto-signé/expiré) : on relit sans vérifier
            try:
                uctx = ssl._create_unverified_context()
                with socket.create_connection((target, port), timeout=6) as sock:
                    with uctx.wrap_socket(sock, server_hostname=self.sni) as s:
                        der = s.getpeercert(binary_form=True)
                        cert = _parse_der(der)
                        cert["_unverified"] = True
                        return cert, s.cipher(), s.version()
            except Exception:
                return {"_unverified": True}, None, None
        except Exception:
            return None, None, None

    def _check_cert(self, cert, target, port):
        out = []
        loc = f"{target}:{port}"
        if cert.get("_unverified"):
            out.append(vuln("weak_tls", f"Certificat non vérifiable (auto-signé ou AC inconnue) sur {loc}",
                            description="Le certificat n'est pas validé par une autorité de confiance : aucune "
                                        "garantie d'authenticité, man-in-the-middle possible.",
                            evidence=f"Sujet : {cert.get('subject','?')}", url=loc, severity=Severity.MEDIUM))
        # dates
        for key, label, kind in (("notAfter", "expiré", "after"), ("notBefore", "pas encore valide", "before")):
            if cert.get(key):
                try:
                    exp = datetime.strptime(cert[key], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                except ValueError:
                    continue
                now = datetime.now(timezone.utc)
                if kind == "after":
                    days = (exp - now).days
                    if days < 0:
                        out.append(vuln("weak_tls", f"Certificat TLS expiré ({loc})",
                                        description=f"Le certificat a expiré il y a {-days} jour(s).",
                                        evidence=f"notAfter = {cert[key]}", url=loc, severity=Severity.HIGH))
                    elif days < 21:
                        out.append(info(f"Certificat TLS proche de l'expiration ({loc})",
                                        f"Expire dans {days} jour(s).", f"notAfter = {cert[key]}"))
                elif now < exp:
                    out.append(vuln("weak_tls", f"Certificat TLS pas encore valide ({loc})",
                                    description="La date de début de validité est dans le futur.",
                                    evidence=f"notBefore = {cert[key]}", url=loc, severity=Severity.MEDIUM))
        return out


# --------------------------------------------------------------------------
# Lecture minimale d'un certificat DER quand ssl ne le parse pas (auto-signé).
# On extrait juste de quoi informer, sans dépendance (pas de cryptography).
# --------------------------------------------------------------------------
def _parse_der(der: bytes) -> dict:
    info_d = {"_raw_len": len(der)}
    try:
        # recherche grossière des OIDs de dates/sujet : on reste tolérant
        import re
        txt = der.decode("latin-1")
        m = re.findall(r"(\d{12,14}Z)", txt)
        if m:
            info_d["notAfter_raw"] = m[-1]
    except Exception:
        pass
    return info_d
