"""
Mini base de vulnérabilités connues (hors-ligne).

OWASP A03:2025 - Software Supply Chain Failures : « vous êtes vulnérable si
vous ne connaissez pas les versions de vos composants ». On extrait la
version des bannières (Server, X-Powered-By, bannière SSH/FTP, scripts JS)
puis on la compare à cette liste de CVE célèbres.

Pas de nmap / vulners / NVD en ligne : la base est volontairement petite et
embarquée. Pour la soutenance, on peut expliquer comment l'étendre (flux
JSON de la NVD, OSV.dev).
"""

import re

# (produit, regex qui capture la version, condition, CVE, gravité, description)
#   condition : ("<", "1.2.3") / ("==", "2.3.4") / ("<=", ...)
KNOWN_VULNS = [
    ("vsftpd", r"vsftpd[ /]?(\d+\.\d+\.\d+)", ("==", "2.3.4"), "CVE-2011-2523", "critical",
     "Porte dérobée dans vsFTPd 2.3.4 : un nom d'utilisateur finissant par ':)' ouvre un shell root sur le port 6200."),
    ("ProFTPD", r"proftpd[ /]?(\d+\.\d+\.\d+)", ("<=", "1.3.5"), "CVE-2015-3306", "critical",
     "mod_copy de ProFTPD permet de copier des fichiers arbitraires sans authentification (RCE)."),
    ("OpenSSH", r"openssh[_ ](\d+\.\d+)", ("<", "7.7"), "CVE-2018-15473", "medium",
     "Énumération des comptes utilisateurs d'OpenSSH < 7.7."),
    ("OpenSSH", r"openssh[_ ](\d+\.\d+)", ("<", "9.8"), "CVE-2024-6387", "high",
     "« regreSSHion » : condition de course dans le gestionnaire de signal de sshd (RCE root sur glibc)."),
    ("Apache httpd", r"apache/(\d+\.\d+\.\d+)", ("==", "2.4.49"), "CVE-2021-41773", "critical",
     "Path traversal et exécution de code à distance dans Apache 2.4.49 (/cgi-bin/.%2e/)."),
    ("Apache httpd", r"apache/(\d+\.\d+\.\d+)", ("==", "2.4.50"), "CVE-2021-42013", "critical",
     "Correctif incomplet de CVE-2021-41773 : path traversal / RCE dans Apache 2.4.50."),
    ("Apache httpd", r"apache/(\d+\.\d+\.\d+)", ("<", "2.4.58"), "CVE-2023-25690", "high",
     "HTTP request smuggling via mod_proxy (Apache < 2.4.56) et autres failles corrigées depuis."),
    ("OpenSSL", r"openssl/(\d+\.\d+\.\d+)", ("<", "1.1.1"), "EOL", "medium",
     "Branche OpenSSL en fin de vie, plus de correctifs de sécurité publics."),
    ("OpenSSL", r"openssl/(1\.0\.1[a-f]?)", ("<", "1.0.1g"), "CVE-2014-0160", "critical",
     "Heartbleed : lecture de la mémoire du serveur (clés privées, sessions)."),
    ("PHP", r"php/(\d+\.\d+\.\d+)", ("<", "8.1.0"), "EOL", "medium",
     "Version de PHP qui ne reçoit plus de correctifs de sécurité."),
    ("PHP", r"php/(\d+\.\d+\.\d+)", ("<", "7.4.21"), "CVE-2021-21704", "high",
     "Multiples failles mémoire (PDO Firebird) corrigées en 7.4.21."),
    ("nginx", r"nginx/(\d+\.\d+\.\d+)", ("<", "1.20.1"), "CVE-2021-23017", "high",
     "Off-by-one dans le résolveur DNS de nginx (écriture hors limites)."),
    ("Microsoft IIS", r"microsoft-iis/(\d+\.\d+)", ("<=", "6.0"), "CVE-2017-7269", "critical",
     "Débordement de tampon WebDAV dans IIS 6.0 (RCE)."),
    ("jQuery", r"jquery[-.]?(\d+\.\d+\.\d+)(?:\.min)?\.js", ("<", "1.9.0"), "CVE-2012-6708", "medium",
     "XSS via le sélecteur $() dans jQuery < 1.9.0."),
    ("jQuery", r"jquery[-.]?(\d+\.\d+\.\d+)(?:\.min)?\.js", ("<", "3.5.0"), "CVE-2020-11022", "medium",
     "XSS dans les méthodes de manipulation du DOM (htmlPrefilter) de jQuery < 3.5.0."),
    ("Redis", r"redis_version:(\d+\.\d+\.\d+)", ("<", "6.0.0"), "CVE-2022-0543", "high",
     "Versions anciennes de Redis : échappement de la sandbox Lua (Debian) et absence d'ACL."),
    ("Werkzeug", r"werkzeug/(\d+\.\d+\.\d+)", ("<", "2.2.3"), "CVE-2023-25577", "medium",
     "Déni de service sur le parsing multipart de Werkzeug < 2.2.3."),
]


def _v(s):
    m = re.match(r"(\d+(?:\.\d+)*)([a-z]?)", s)
    nums = tuple(int(x) for x in m.group(1).split(".")) if m else (0,)
    return nums + ((ord(m.group(2)) if m and m.group(2) else 0),)


def _cmp(a, b):
    a, b = _v(a), _v(b)
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _matches(version, cond):
    op, ref = cond
    c = _cmp(version, ref)
    return {"==": c == 0, "<": c < 0, "<=": c <= 0, ">": c > 0}[op]


def lookup(text: str):
    """Renvoie la liste des vulnérabilités connues dont la signature apparaît dans text."""
    found = []
    low = text.lower()
    for product, regex, cond, cve, sev, desc in KNOWN_VULNS:
        for m in re.finditer(regex, low):
            version = m.group(1)
            if _matches(version, cond):
                found.append({"product": product, "version": version, "cve": cve,
                              "severity": sev, "description": desc})
                break
    return found


def extract_versions(text: str):
    """Liste (produit, version) visibles dans une bannière, pour l'inventaire (SBOM)."""
    out = set()
    for product, regex, *_ in KNOWN_VULNS:
        for m in re.finditer(regex, text.lower()):
            out.add((product, m.group(1)))
    return sorted(out)
