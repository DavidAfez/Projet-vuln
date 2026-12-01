"""
MODULE À COMPLÉTER — squelette fourni.

Scanner OWASP "maison" : quelques tests de base du Top 10, SANS sqlmap.
Volontairement simple et pédagogique — à enrichir par l'équipe.

Tests esquissés :
  - En-têtes de sécurité manquants (A05 - Security Misconfiguration)
  - Injection SQL basique (A03 - Injection)
  - XSS réfléchi basique (A03 - Injection)

Chaque test est une méthode indépendante -> facile à se répartir à plusieurs.
"""

import urllib.request
import urllib.parse
import urllib.error

from core.module_base import AttackModule, Finding, Severity

# En-têtes de sécurité qu'un serveur bien configuré devrait renvoyer.
SECURITY_HEADERS = {
    "Content-Security-Policy": "Limite les sources de scripts (anti-XSS).",
    "X-Frame-Options": "Protège du clickjacking.",
    "X-Content-Type-Options": "Empêche le MIME sniffing.",
    "Strict-Transport-Security": "Force le HTTPS.",
}

# Charges utiles classiques. Si la réponse contient une erreur SQL, c'est suspect.
SQLI_PAYLOADS = ["'", "' OR '1'='1", "'; --"]
SQL_ERROR_MARKERS = ["sql syntax", "mysql", "sqlite", "psql", "odbc", "you have an error"]

# Charge XSS. Si elle est renvoyée telle quelle dans la page, c'est réfléchi.
XSS_PAYLOAD = "<script>xss_probe_123</script>"


class OwaspScanner(AttackModule):
    name = "owasp_scanner"
    description = "Tests OWASP de base : headers, SQLi, XSS (sans sqlmap)"

    def _base_url(self, target, options):
        port = options.get("port", 5000)
        return f"http://{target}:{port}"

    def _check_security_headers(self, url) -> list:
        findings = []
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                headers = {k.lower(): v for k, v in resp.getheaders()}
        except Exception as exc:
            return [Finding("En-têtes non récupérables", Severity.INFO, str(exc))]

        for header, why in SECURITY_HEADERS.items():
            if header.lower() not in headers:
                findings.append(Finding(
                    title=f"En-tête de sécurité manquant : {header}",
                    severity=Severity.MEDIUM,
                    description=why,
                    recommendation=f"Ajouter l'en-tête {header} côté serveur.",
                ))
        return findings

    def _check_sql_injection(self, url, options) -> list:
        """
        TODO : ciblage du paramètre à tester.
        Ici on teste un paramètre GET 'id' par défaut : url?id=<payload>.
        À adapter : lister les paramètres/formulaires réels de la cible.
        """
        param = options.get("sqli_param", "id")
        findings = []
        for payload in SQLI_PAYLOADS:
            test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
            try:
                with urllib.request.urlopen(test_url, timeout=5) as resp:
                    body = resp.read().decode(errors="ignore").lower()
            except urllib.error.HTTPError as e:
                body = str(e).lower()
            except Exception:
                continue

            if any(marker in body for marker in SQL_ERROR_MARKERS):
                findings.append(Finding(
                    title="Possible injection SQL",
                    severity=Severity.HIGH,
                    description=f"Le paramètre '{param}' renvoie une erreur SQL.",
                    evidence=f"Payload : {payload}",
                    recommendation="Utiliser des requêtes paramétrées (prepared statements).",
                ))
                break
        return findings

    def _check_xss(self, url, options) -> list:
        """TODO : idem, cibler les vrais paramètres réfléchis de la cible."""
        param = options.get("xss_param", "q")
        findings = []
        test_url = f"{url}?{param}={urllib.parse.quote(XSS_PAYLOAD)}"
        try:
            with urllib.request.urlopen(test_url, timeout=5) as resp:
                body = resp.read().decode(errors="ignore")
            if "xss_probe_123" in body and "<script>" in body:
                findings.append(Finding(
                    title="Possible XSS réfléchi",
                    severity=Severity.HIGH,
                    description=f"Le paramètre '{param}' renvoie le script sans l'échapper.",
                    evidence=f"Payload : {XSS_PAYLOAD}",
                    recommendation="Échapper les sorties HTML (templating auto-escapé).",
                ))
        except Exception:
            pass
        return findings

    def run(self, target: str, options: dict) -> list:
        url = self._base_url(target, options)
        findings = []
        findings += self._check_security_headers(url)
        findings += self._check_sql_injection(url, options)
        findings += self._check_xss(url, options)

        if not findings:
            findings.append(Finding(
                title="Aucune vulnérabilité OWASP basique détectée",
                severity=Severity.INFO,
            ))
        return findings
