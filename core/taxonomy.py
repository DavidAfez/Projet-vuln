"""
Taxonomie des vulnérabilités : relie chaque type de faille aux référentiels
vus en cours.

  - OWASP Top 10 2025 (Lecture 3 - Web application security)
  - CWE (Common Weakness Enumeration, MITRE)
  - STRIDE  (Lecture 4 - Threat modeling, Microsoft)
  - CIA / DAD (Lecture 4 - Confidentiality / Integrity / Availability)
  - DREAD   (Lecture 4 - priorisation : Damage, Reproducibility,
             Exploitability, Affected users, Discoverability)
  - un score CVSS indicatif (0-10)

Un module crée une faille avec `vuln("sqli", title=..., evidence=...)` : la
gravité et toutes les métadonnées sont remplies automatiquement à partir de
cette table. Résultat : rapport homogène, et le score de risque global
(core/risk.py) s'appuie sur des valeurs justifiables.

VulnFinding hérite de Finding (core/module_base.py n'est pas modifié) : le
moteur, le rapport et la GUI continuent à le traiter comme un Finding normal,
avec des champs en plus.
"""

from dataclasses import dataclass

from core.module_base import Finding, Severity

# --------------------------------------------------------------------------
# OWASP Top 10 - édition 2025 (celle du cours)
# --------------------------------------------------------------------------
OWASP_2025 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Logging & Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}

STRIDE = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information disclosure",
    "D": "Denial of service",
    "E": "Elevation of privilege",
}


@dataclass
class VulnFinding(Finding):
    """Finding enrichi des référentiels du cours (sérialisé via asdict)."""
    vuln_id: str = ""        # clé dans TAXONOMY
    owasp: str = ""          # ex. "A05"
    owasp_name: str = ""     # ex. "Injection"
    cwe: str = ""            # ex. "CWE-89"
    stride: str = ""         # ex. "TIE"
    cia: str = ""            # ex. "CI"
    cvss: float = 0.0        # score indicatif
    dread: int = 0           # somme DREAD /50
    url: str = ""            # point d'entrée concerné
    parameter: str = ""      # paramètre concerné
    effort: str = ""         # facilité de remédiation : "rapide" / "moderee" / "lourde"


# --------------------------------------------------------------------------
# Table centrale : type de faille -> métadonnées
#   sev, owasp, cwe, stride, cia, cvss, dread(D,R,E,A,D), recommandation
# --------------------------------------------------------------------------
_T = Severity
TAXONOMY = {
    # ---- Injection (A05) ----
    "sqli": (_T.CRITICAL, "A05", "CWE-89", "TIE", "CIA", 9.8, (10, 9, 8, 10, 8),
             "Requêtes paramétrées (prepared statements), jamais de concaténation de "
             "l'entrée utilisateur dans le SQL. Compte BDD au moindre privilège."),
    "sqli_auth_bypass": (_T.CRITICAL, "A05", "CWE-89", "SE", "CIA", 9.8, (10, 10, 9, 10, 8),
             "Requêtes paramétrées sur le formulaire de login ; ne jamais construire "
             "la clause WHERE par concaténation."),
    "xss_reflected": (_T.HIGH, "A05", "CWE-79", "TI", "CI", 6.1, (6, 9, 8, 6, 8),
             "Encodage contextuel des sorties (HTML, attribut, JS), templates auto-"
             "échappés, Content-Security-Policy, cookies HttpOnly."),
    "xss_stored": (_T.HIGH, "A05", "CWE-79", "TIE", "CI", 7.4, (8, 10, 8, 10, 7),
             "Encoder à l'affichage toute donnée stockée, assainir le HTML autorisé "
             "(liste blanche), CSP stricte."),
    "cmd_injection": (_T.CRITICAL, "A05", "CWE-78", "TIDE", "CIA", 9.8, (10, 9, 8, 10, 6),
             "Ne jamais passer l'entrée à un shell ; utiliser des API sans shell "
             "(subprocess avec liste d'arguments) et une liste blanche."),
    "ssti": (_T.CRITICAL, "A05", "CWE-1336", "TIE", "CIA", 9.0, (10, 9, 7, 10, 5),
             "Ne jamais construire un template à partir de l'entrée ; passer les "
             "données comme variables de contexte. Moteur en mode sandbox."),
    "path_traversal": (_T.HIGH, "A01", "CWE-22", "I", "C", 7.5, (8, 10, 8, 8, 7),
             "Normaliser le chemin puis vérifier qu'il reste dans le dossier autorisé ; "
             "utiliser des identifiants plutôt que des noms de fichiers."),
    "xxe": (_T.HIGH, "A02", "CWE-611", "ID", "CA", 8.2, (8, 9, 7, 8, 5),
             "Désactiver les DTD et la résolution des entités externes du parseur XML "
             "(ex. defusedxml en Python), préférer JSON."),
    # ---- Contrôle d'accès (A01) ----
    "idor": (_T.HIGH, "A01", "CWE-639", "IE", "CI", 7.5, (8, 10, 9, 10, 8),
             "Vérifier côté serveur, à chaque requête, que l'objet appartient à "
             "l'utilisateur ; identifiants non prédictibles (UUID)."),
    "missing_auth": (_T.HIGH, "A01", "CWE-306", "E", "CIA", 8.2, (9, 10, 9, 10, 7),
             "Refuser par défaut : authentification et contrôle de rôle (RBAC) "
             "obligatoires sur chaque route sensible."),
    "privesc_cookie": (_T.CRITICAL, "A01", "CWE-565", "SE", "CIA", 8.8, (9, 10, 9, 10, 6),
             "Ne jamais faire confiance à un rôle stocké côté client ; le rôle vient "
             "de la session serveur ou d'un jeton signé et vérifié."),
    "unsafe_http_method": (_T.HIGH, "A01", "CWE-650", "TE", "IA", 7.5, (8, 9, 8, 9, 6),
             "Protéger PUT/DELETE par authentification + autorisation, désactiver les "
             "méthodes inutiles."),
    "open_redirect": (_T.MEDIUM, "A01", "CWE-601", "S", "C", 4.7, (4, 10, 9, 6, 8),
             "Liste blanche des destinations, ou redirections uniquement relatives."),
    "ssrf": (_T.HIGH, "A01", "CWE-918", "IE", "CI", 8.6, (9, 9, 7, 8, 5),
             "Liste blanche des hôtes autorisés, bloquer les IP internes / "
             "169.254.169.254, pas de redirections suivies."),
    "csrf": (_T.MEDIUM, "A01", "CWE-352", "TS", "I", 6.5, (6, 8, 7, 8, 6),
             "Jeton anti-CSRF par formulaire, cookie SameSite=Lax/Strict."),
    "cors": (_T.MEDIUM, "A02", "CWE-942", "I", "C", 6.5, (6, 9, 7, 8, 6),
             "Ne pas refléter l'Origin ; liste blanche explicite, jamais '*' avec "
             "credentials."),
    # ---- Mauvaise configuration (A02) ----
    "missing_header": (_T.LOW, "A02", "CWE-693", "TI", "CI", 3.1, (3, 10, 5, 6, 10),
             "Ajouter l'en-tête de sécurité côté serveur / reverse-proxy."),
    "missing_csp": (_T.MEDIUM, "A02", "CWE-1021", "TI", "CI", 4.3, (5, 10, 5, 8, 10),
             "Définir une Content-Security-Policy restrictive (default-src 'self')."),
    "verbose_error": (_T.MEDIUM, "A10", "CWE-209", "I", "C", 5.3, (5, 10, 9, 5, 9),
             "Messages d'erreur génériques en production, journaliser le détail côté "
             "serveur uniquement, mode debug désactivé."),
    "info_disclosure": (_T.LOW, "A02", "CWE-200", "I", "C", 3.7, (3, 10, 9, 5, 9),
             "Masquer les bannières et versions (Server, X-Powered-By)."),
    "sensitive_file": (_T.HIGH, "A02", "CWE-538", "I", "C", 7.5, (8, 10, 10, 8, 7),
             "Retirer du webroot les fichiers sensibles (.git, .env, sauvegardes), "
             "bloquer leur accès dans la config du serveur."),
    "directory_listing": (_T.MEDIUM, "A02", "CWE-548", "I", "C", 5.3, (5, 10, 10, 5, 8),
             "Désactiver l'indexation automatique des répertoires."),
    "debug_enabled": (_T.HIGH, "A02", "CWE-489", "IE", "CI", 7.5, (8, 10, 9, 7, 7),
             "Désactiver les pages / routes de debug en production."),
    "trace_enabled": (_T.LOW, "A02", "CWE-693", "I", "C", 3.7, (3, 10, 6, 5, 8),
             "Désactiver la méthode TRACE (Cross-Site Tracing)."),
    "default_service": (_T.HIGH, "A02", "CWE-1188", "IE", "CIA", 7.5, (8, 9, 8, 8, 8),
             "Désactiver ou restreindre (pare-feu) les services non nécessaires."),
    # ---- Composants (A03) ----
    "vulnerable_component": (_T.HIGH, "A03", "CWE-1104", "TIE", "CIA", 8.1, (9, 8, 7, 10, 8),
             "Mettre à jour le composant, maintenir un inventaire (SBOM) et surveiller "
             "les CVE (NVD, OSV)."),
    "outdated_component": (_T.MEDIUM, "A03", "CWE-1104", "TIE", "CIA", 5.0, (5, 6, 5, 8, 8),
             "Mettre à jour vers une version maintenue."),
    # ---- Crypto (A04) ----
    "no_https": (_T.MEDIUM, "A04", "CWE-319", "IT", "CI", 5.9, (6, 7, 5, 10, 10),
             "Servir uniquement en HTTPS (TLS 1.2+, idéalement 1.3) + HSTS."),
    "weak_tls": (_T.HIGH, "A04", "CWE-326", "IT", "CI", 7.4, (7, 6, 5, 10, 8),
             "Désactiver SSLv3 / TLS 1.0 / 1.1 et les suites faibles."),
    "weak_hash": (_T.HIGH, "A04", "CWE-916", "I", "C", 7.5, (8, 8, 7, 10, 6),
             "Hacher les mots de passe avec Argon2id / bcrypt / scrypt + sel (pas MD5 "
             "ni SHA-1, ni hash rapide)."),
    "jwt_none": (_T.CRITICAL, "A04", "CWE-347", "SE", "CIA", 9.1, (10, 10, 8, 10, 6),
             "Imposer l'algorithme attendu à la vérification ; refuser alg=none."),
    "jwt_weak_secret": (_T.CRITICAL, "A04", "CWE-798", "SE", "CIA", 9.1, (10, 10, 7, 10, 5),
             "Secret HMAC long et aléatoire (≥ 256 bits), stocké hors du code."),
    "insecure_cookie": (_T.MEDIUM, "A07", "CWE-1004", "SI", "C", 5.4, (6, 8, 6, 8, 9),
             "Cookies de session HttpOnly + Secure + SameSite."),
    "predictable_session": (_T.CRITICAL, "A07", "CWE-330", "SE", "CI", 9.1, (10, 9, 8, 10, 6),
             "Identifiant de session aléatoire (CSPRNG, ≥128 bits) généré côté serveur."),
    "cleartext_secret": (_T.HIGH, "A04", "CWE-312", "I", "C", 7.5, (8, 10, 9, 8, 7),
             "Ne jamais exposer de secrets / mots de passe en clair."),
    # ---- Authentification (A07) ----
    "weak_credentials": (_T.CRITICAL, "A07", "CWE-521", "SE", "CIA", 9.8, (10, 10, 9, 8, 7),
             "Politique de mots de passe (≥12 caractères, phrases de passe, refus des "
             "mots de passe connus), MFA."),
    "default_credentials": (_T.CRITICAL, "A07", "CWE-1392", "SE", "CIA", 9.8, (10, 10, 10, 8, 9),
             "Changer les identifiants par défaut avant la mise en production."),
    "no_rate_limit": (_T.MEDIUM, "A07", "CWE-307", "S", "C", 5.3, (6, 10, 9, 8, 8),
             "Limiter les tentatives (rate limiting, verrouillage progressif, CAPTCHA)."),
    "user_enumeration": (_T.MEDIUM, "A07", "CWE-204", "I", "C", 5.3, (4, 10, 9, 8, 8),
             "Message d'erreur identique pour « utilisateur inconnu » et « mauvais "
             "mot de passe », temps de réponse constant."),
    "no_csrf_login": (_T.LOW, "A07", "CWE-352", "S", "I", 4.3, (4, 8, 7, 6, 7),
             "Jeton anti-CSRF aussi sur le formulaire de connexion."),
    "session_fixation": (_T.HIGH, "A07", "CWE-384", "S", "CI", 7.5, (8, 7, 6, 8, 5),
             "Régénérer l'identifiant de session après authentification."),
    # ---- Intégrité (A08) ----
    "unsigned_data": (_T.HIGH, "A08", "CWE-345", "TE", "I", 7.5, (8, 9, 8, 8, 6),
             "Signer (HMAC) les données sensibles stockées côté client et vérifier la "
             "signature côté serveur."),
    "missing_sri": (_T.LOW, "A08", "CWE-353", "T", "I", 3.7, (5, 5, 3, 10, 7),
             "Ajouter l'attribut integrity (SRI) aux scripts tiers."),
    # ---- Journalisation (A09) ----
    "no_alerting": (_T.LOW, "A09", "CWE-778", "R", "", 3.0, (3, 10, 8, 5, 4),
             "Journaliser et alerter sur les échecs d'authentification répétés "
             "(SIEM, seuils)."),
    # ---- Conditions exceptionnelles (A10) ----
    "unhandled_exception": (_T.MEDIUM, "A10", "CWE-755", "ID", "CA", 5.3, (5, 10, 9, 5, 8),
             "Valider les entrées (type, longueur), gérer les exceptions et renvoyer "
             "des erreurs génériques."),
    "fail_open": (_T.HIGH, "A10", "CWE-636", "E", "CI", 7.5, (8, 7, 7, 8, 5),
             "En cas d'erreur, refuser l'accès (fail closed)."),
    # ---- Conception (A06) ----
    "business_logic": (_T.HIGH, "A06", "CWE-840", "T", "I", 7.1, (7, 9, 8, 8, 6),
             "Valider les règles métier côté serveur (quantités, prix, états)."),
    # ---- Disponibilité ----
    "dos_flood": (_T.MEDIUM, "A06", "CWE-770", "D", "A", 5.3, (6, 10, 9, 10, 8),
             "Rate limiting, limite de connexions, mise à l'échelle, WAF/anti-DDoS."),
    "dos_slowloris": (_T.HIGH, "A06", "CWE-400", "D", "A", 7.5, (7, 10, 9, 10, 7),
             "Timeouts de lecture des en-têtes courts, limite de connexions par IP, "
             "reverse-proxy événementiel (nginx)."),
    # ---- Réseau ----
    "risky_port": (_T.HIGH, "A02", "CWE-1327", "IE", "CIA", 7.5, (8, 9, 8, 8, 9),
             "Fermer le port ou le restreindre par pare-feu / VPN."),
    "cleartext_protocol": (_T.MEDIUM, "A04", "CWE-319", "IT", "CI", 5.9, (6, 8, 6, 8, 9),
             "Remplacer par la version chiffrée (SFTP/SSH, FTPS, HTTPS)."),
}


# --------------------------------------------------------------------------
# Facilité de remédiation (effort pour corriger), indépendante de la gravité.
# On distingue l'effort du *risque* : une faille grave peut être rapide à
# corriger (ex. fermer un port), une faille moyenne peut demander un
# refonte (ex. logique métier). Sert à prioriser les « quick wins ».
#   rapide  : changement de configuration, en-tête, mise à jour, drapeau
#   moderee : correctif de code ciblé (requête paramétrée, encodage, hachage)
#   lourde  : refonte de conception / d'architecture
# --------------------------------------------------------------------------
REMEDIATION_EFFORT = {
    # rapide : config / flag / fermeture / mise à jour
    "missing_header": "rapide", "missing_csp": "rapide", "info_disclosure": "rapide",
    "directory_listing": "rapide", "trace_enabled": "rapide", "no_https": "rapide",
    "weak_tls": "rapide", "cors": "rapide", "insecure_cookie": "rapide",
    "default_credentials": "rapide", "debug_enabled": "rapide", "sensitive_file": "rapide",
    "missing_sri": "rapide", "no_alerting": "rapide", "risky_port": "rapide",
    "cleartext_protocol": "rapide", "default_service": "rapide", "open_redirect": "rapide",
    "no_csrf_login": "rapide", "jwt_none": "rapide", "unsafe_http_method": "rapide",
    "verbose_error": "rapide", "outdated_component": "rapide", "vulnerable_component": "rapide",
    # moderee : correctif de code ciblé
    "sqli": "moderee", "sqli_auth_bypass": "moderee", "xss_reflected": "moderee",
    "xss_stored": "moderee", "cmd_injection": "moderee", "ssti": "moderee",
    "path_traversal": "moderee", "xxe": "moderee", "idor": "moderee",
    "missing_auth": "moderee", "privesc_cookie": "moderee", "ssrf": "moderee",
    "csrf": "moderee", "weak_hash": "moderee", "jwt_weak_secret": "moderee",
    "predictable_session": "moderee", "weak_credentials": "moderee", "no_rate_limit": "moderee",
    "user_enumeration": "moderee", "session_fixation": "moderee", "unsigned_data": "moderee",
    "cleartext_secret": "moderee", "unhandled_exception": "moderee", "fail_open": "moderee",
    "dos_flood": "moderee", "dos_slowloris": "moderee",
    # lourde : refonte de conception
    "business_logic": "lourde",
}


def _dread_sum(d):
    return sum(d) if d else 0


def vuln(vuln_id: str, title: str, description: str = "", evidence: str = "",
         recommendation: str = "", severity: Severity = None, url: str = "",
         parameter: str = "") -> VulnFinding:
    """Fabrique un VulnFinding pré-rempli à partir de la taxonomie."""
    sev, owasp, cwe, stride, cia, cvss, dread, reco = TAXONOMY[vuln_id]
    return VulnFinding(
        title=title,
        severity=severity or sev,
        description=description,
        evidence=evidence[:4000],
        recommendation=recommendation or reco,
        vuln_id=vuln_id,
        owasp=owasp,
        owasp_name=OWASP_2025.get(owasp, ""),
        cwe=cwe,
        stride=stride,
        cia=cia,
        cvss=cvss,
        dread=_dread_sum(dread),
        url=url,
        parameter=parameter,
        effort=REMEDIATION_EFFORT.get(vuln_id, "moderee"),
    )


def info(title: str, description: str = "", evidence: str = "") -> Finding:
    """Finding purement informatif (pas une vulnérabilité)."""
    return Finding(title=title, severity=Severity.INFO,
                   description=description, evidence=evidence[:4000])
