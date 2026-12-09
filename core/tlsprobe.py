"""
Sonde TLS maison (pour le module tls_audit).

But : interroger un service TLS SANS outil externe (pas de sslscan, pas de
testssl.sh). On utilise uniquement les modules `ssl` et `socket` de la
bibliothèque standard, ce qui reste cohérent avec la contrainte du sujet
« tout coder soi-même ».

Ce qu'on récupère d'un service :
  - le protocole et la suite de chiffrement réellement négociés,
  - si le certificat est de confiance (sinon : expiré ? auto-signé ?
    mauvais nom d'hôte ?),
  - la liste des versions de protocole que le serveur accepte encore
    (pour repérer SSLv3 / TLS 1.0 / 1.1, qui sont obsolètes).

Rappel du principe du handshake TLS : le client propose des versions et des
suites de chiffrement, le serveur en choisit une et présente son certificat.
En forçant une seule version à la fois, on sait lesquelles le serveur accepte.
"""

import http.client
import socket
import ssl

# Jetons qu'on retrouve dans le nom d'une suite de chiffrement faible.
# RC4/DES/3DES sont cassés ou trop lents à casser, NULL = pas de chiffrement,
# EXPORT = bridé volontairement (années 90), MD5 = intègre cassé, ANON/ADH =
# pas d'authentification du serveur.
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "NULL", "EXP", "EXPORT",
                      "MD5", "ANON", "ADH", "RC2")

# Versions considérées obsolètes (à ne plus accepter côté serveur).
OBSOLETE_PROTOCOLS = ("SSLv3", "TLSv1", "TLSv1.1")


def weak_cipher(cipher_name: str) -> bool:
    """Vrai si le nom de la suite contient un marqueur de faiblesse connu."""
    name = (cipher_name or "").upper()
    return any(tok in name for tok in WEAK_CIPHER_TOKENS)


def classify_cert_error(message: str) -> str:
    """
    Traduit le message d'erreur de vérification du certificat en une étiquette
    courte. Permet de tester cette logique sans accès réseau (voir les tests).
    """
    m = (message or "").lower()
    if "expired" in m:
        return "expired"
    if "self-signed" in m or "self signed" in m:
        return "self_signed"
    if "hostname mismatch" in m or "doesn't match" in m or "ip address mismatch" in m:
        return "hostname"
    if "unable to get local issuer" in m or "unable to verify" in m:
        return "untrusted"
    return "untrusted" if m else ""


def _context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        # Pour inspecter un certificat invalide, il faut d'abord désactiver la
        # vérification du nom d'hôte, PUIS celle du certificat (l'ordre compte).
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def probe(host: str, port: int, server_hostname: str = None, timeout: float = 5.0) -> dict:
    """
    Fait un handshake TLS avec la cible et renvoie ce qu'on a observé.
    Renvoie {"tls": False, ...} si le port ne parle pas TLS.
    """
    sni = server_hostname or host
    result = {"port": port, "tls": False}

    # 1) Handshake SANS vérification : marche même si le certificat est pourri,
    #    ce qui nous donne le protocole, la suite négociée et le certificat brut.
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with _context(verify=False).wrap_socket(raw, server_hostname=sni) as s:
                cipher = s.cipher() or ("", "", 0)
                result.update({
                    "tls": True,
                    "protocol": s.version(),      # ex. "TLSv1.2"
                    "cipher": cipher[0],
                    "bits": cipher[2],
                    "cert_der_len": len(s.getpeercert(binary_form=True) or b""),
                })
    except (ssl.SSLError, socket.timeout, OSError):
        return result  # pas de TLS ici

    # 2) Handshake AVEC vérification : nous dit si le certificat est de
    #    confiance. En cas d'échec, le message précise pourquoi.
    result["trusted"] = False
    result["cert_issue"] = ""
    result["not_after"] = None
    result["days_left"] = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            vctx = _context(verify=True)
            vctx.load_default_certs()
            with vctx.wrap_socket(raw, server_hostname=sni) as s:
                cert = s.getpeercert() or {}
                result["trusted"] = True
                if cert.get("notAfter"):
                    result["not_after"] = cert["notAfter"]
                    import time
                    try:
                        left = ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()
                        result["days_left"] = int(left // 86400)
                    except ValueError:
                        pass
    except ssl.SSLCertVerificationError as e:
        result["cert_issue"] = classify_cert_error(str(e))
    except (ssl.SSLError, socket.timeout, OSError):
        result["cert_issue"] = "untrusted"

    return result


def supported_protocols(host: str, port: int, server_hostname: str = None,
                        timeout: float = 5.0) -> dict:
    """
    Teste, une par une, les versions de protocole que le serveur accepte.
    Renvoie { "TLSv1.2": "accepted" | "refused" | "unavailable", ... }.

    "unavailable" = la version est désactivée dans notre propre OpenSSL, donc
    on ne peut pas la tester depuis cette machine (on ne conclut rien).
    """
    sni = server_hostname or host
    versions = [
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ("TLSv1", ssl.TLSVersion.TLSv1),
    ]
    if hasattr(ssl.TLSVersion, "SSLv3"):
        versions.append(("SSLv3", ssl.TLSVersion.SSLv3))

    out = {}
    for label, ver in versions:
        ctx = _context(verify=False)
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
        except (ValueError, OSError):
            out[label] = "unavailable"
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni):
                    out[label] = "accepted"
        except ssl.SSLError:
            out[label] = "refused"
        except (socket.timeout, OSError):
            out[label] = "refused"
    return out


def hsts_header(host: str, port: int, server_hostname: str = None,
                timeout: float = 5.0):
    """
    Récupère l'en-tête Strict-Transport-Security d'un service HTTPS.
    Renvoie la valeur de l'en-tête, "" s'il est absent, ou None si injoignable.
    On fait la requête nous-mêmes en HTTPS (contexte non vérifié pour ne pas
    échouer sur un certificat auto-signé de labo).
    """
    sni = server_hostname or host
    ctx = _context(verify=False)
    try:
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        conn.request("GET", "/", headers={"Host": sni})
        resp = conn.getresponse()
        value = resp.getheader("Strict-Transport-Security")
        conn.close()
        return value or ""
    except Exception:
        return None
