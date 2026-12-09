"""
Reconnaissance web : la phase 1 de tout test d'intrusion (« information
gathering »). On ne peut attaquer que ce qu'on connaît.

  1. Fingerprinting : en-têtes Server / X-Powered-By, scripts JS et leurs
     versions -> comparaison avec la base de CVE (OWASP A03 Supply Chain)
  2. Crawl : pages, formulaires, paramètres, robots.txt, sitemap.xml
     -> stockés dans le contexte : les modules d'injection les utilisent
  3. Forced browsing : on teste une liste de chemins sensibles
     (.git, .env, sauvegardes, consoles de debug...) - équivalent maison de
     dirb/gobuster, avec détection des « soft 404 »
  4. Fuites dans le code HTML : commentaires, scripts sans SRI

Les chemins trouvés (admin, API, endpoints POST) sont transmis aux modules
suivants via le contexte.
"""

import re
from concurrent.futures import ThreadPoolExecutor

from core.context import get_context
from core.http import HttpClient
from core.module_base import AttackModule, Severity
from core.taxonomy import vuln, info
from core import vulndb

SECRET_RE = re.compile(r"(passw(or)?d|secret|api[_-]?key|token|access[_-]?key|private)\s*[=:]\s*\S+"
                       r"|://[^/\s:@]+:[^@\s]+@", re.I)   # identifiants dans une URL


class WebRecon(AttackModule):
    name = "web_recon"
    description = "Reconnaissance web : fingerprinting, crawl, fichiers sensibles (.git, .env, backups), composants"
    order = 20
    category = "Reconnaissance"
    options_schema = [
        {"name": "max_pages", "label": "Pages max (crawl)", "type": "number", "default": 60},
        {"name": "wordlist", "label": "Wordlist chemins", "type": "text", "default": "wordlists/web_paths.txt"},
    ]

    def run(self, target: str, options: dict) -> list:
        ctx = get_context(options, target)
        client = HttpClient(timeout=float(options.get("timeout", 4)))
        bases = ctx.get_web_bases(options, client)
        if not bases:
            return [info("Aucune application web détectée",
                         "Aucun service HTTP n'a répondu (ports web courants testés).")]
        findings = []
        for base in bases:
            ctx.log(f"Reconnaissance de {base}")
            findings += self._fingerprint(ctx, client, base)
            sm = ctx.get_sitemap(base, client, int(options.get("max_pages", 60)))
            findings.append(info(f"Cartographie de {base}",
                                 f"{len(sm.pages)} page(s), {len(sm.forms)} formulaire(s), "
                                 f"{sum(len(v) for v in sm.params.values())} paramètre(s) GET",
                                 "\n".join(sorted(sm.pages))[:3000]))
            findings += self._html_leaks(ctx, sm, base)
            findings += self._forced_browsing(ctx, client, base, options)
        return findings

    # ------------------------------------------------------------------
    def _fingerprint(self, ctx, client, base):
        out = []
        r = client.get(base + "/")
        banner = " ".join(f"{k}: {v}" for k, v in r.headers
                          if k.lower() in ("server", "x-powered-by", "x-aspnet-version", "x-generator"))
        if banner:
            out.append(vuln("info_disclosure", "Versions des composants divulguées dans les en-têtes",
                            description="Les en-têtes révèlent le logiciel serveur et sa version : "
                                        "un attaquant cherche directement les exploits correspondants.",
                            evidence=banner, url=base))
        seen = ctx.data.setdefault("cve_seen", set())
        port = base.rsplit(":", 1)[-1] if base.count(":") == 2 else ("443" if base.startswith("https") else "80")
        text = banner + " " + " ".join(re.findall(r'src=["\']([^"\']+\.js)', r.text, re.I))
        inventory = vulndb.extract_versions(text)
        if inventory:
            ctx.data.setdefault("sbom", {})[base] = inventory
            out.append(info("Inventaire des composants détectés (SBOM partiel)",
                            "Composants et versions identifiés côté serveur et client.",
                            "\n".join(f"{p} {v}" for p, v in inventory)))
        for v in vulndb.lookup(text):
            key = (v["cve"], v["product"], str(port))
            if key in seen:
                continue
            seen.add(key)
            kind = "vulnerable_component" if v["cve"] != "EOL" else "outdated_component"
            label = f"vulnérable ({v['cve']})" if v["cve"] != "EOL" else "obsolète (fin de support)"
            out.append(vuln(kind, f"{v['product']} {v['version']} {label}",
                            description=v["description"], evidence=banner or text[:300],
                            severity=Severity(v["severity"]), url=base))
        return out

    def _html_leaks(self, ctx, sm, base):
        out = []
        interesting = [c for c in sm.comments if re.search(r"todo|fixme|password|passwd|mdp|compte|admin|debug|key", c, re.I)]
        if interesting:
            out.append(vuln("info_disclosure", "Commentaires HTML sensibles",
                            description="Des commentaires laissés dans le code HTML donnent des indices à l'attaquant.",
                            evidence="\n".join(sorted(set(interesting)))[:1500], url=base))
        external = {s["src"] for s in sm.scripts
                    if s["src"].startswith(("http://", "https://", "//")) and not s["integrity"]}
        if external:
            out.append(vuln("missing_sri", "Scripts tiers chargés sans Subresource Integrity",
                            description="Si le CDN est compromis, le script modifié s'exécute chez tous les "
                                        "visiteurs (attaque de la chaîne d'approvisionnement côté client).",
                            evidence="\n".join(sorted(external)), url=base))
        return out

    def _forced_browsing(self, ctx, client, base, options):
        path_file = options.get("wordlist", "wordlists/web_paths.txt")
        try:
            with open(path_file, encoding="utf-8") as f:
                paths = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except FileNotFoundError:
            return [info("Wordlist de chemins introuvable", path_file)]

        # Référence « soft 404 » : comment l'appli répond-elle à un chemin inexistant ?
        ref = client.get(base + "/aas-does-not-exist-8f3k2")
        ref_len = len(ref.raw)

        def probe(path):
            return path, client.clone().get(f"{base}/{path}")

        found = []
        with ThreadPoolExecutor(max_workers=10) as pool:
            for path, r in pool.map(probe, paths):
                if r.status == 0 or r.status == 404:
                    continue
                if r.status == ref.status and abs(len(r.raw) - ref_len) < 20:
                    continue                      # soft 404
                found.append((path, r))

        out, post_endpoints, protected = [], [], []
        for path, r in found:
            url = f"{base}/{path}"
            body = r.text
            ctx.log(f"forced browsing : {r.status} /{path}")
            if r.status == 405:
                post_endpoints.append(url)
                continue
            if r.status in (401, 403):
                protected.append(url)
                continue
            if r.status >= 300:
                continue
            secrets = SECRET_RE.findall(body)
            low = path.lower()
            if low.startswith((".git", ".svn", ".hg")):
                out.append(vuln("sensitive_file", f"Dépôt de code source exposé : /{path}",
                                description="Le dossier de versionnement est accessible : on peut reconstruire "
                                            "tout le code source (outils type git-dumper) et y trouver des secrets.",
                                evidence=body[:500], url=url))
            elif "index of" in body.lower():
                out.append(vuln("directory_listing", f"Listing de répertoire activé : /{path}",
                                description="Le serveur liste le contenu du dossier.",
                                evidence=re.sub(r"<[^>]+>", " ", body)[:600], url=url))
            elif any(k in low for k in ("debug", "console", "phpinfo", "info.php", "actuator", "server-status")):
                out.append(vuln("debug_enabled", f"Page de debug / d'administration technique exposée : /{path}",
                                description="Ces pages révèlent la configuration interne (clés, chemins, versions).",
                                evidence=re.sub(r"<[^>]+>", " ", body)[:600], url=url))
            elif any(low.endswith(ext) for ext in (".zip", ".sql", ".tar.gz", ".bak", ".env", ".local",
                                                    ".htpasswd", "id_rsa", ".yml", ".json")) or low.startswith(".env"):
                if low.endswith(".json") and not secrets and "swagger" not in low and "openapi" not in low:
                    ctx.data.setdefault("api_paths", []).append(url)
                    continue
                out.append(vuln("sensitive_file", f"Fichier sensible accessible : /{path}",
                                description="Sauvegarde, configuration ou fichier secret téléchargeable par n'importe qui.",
                                evidence=body[:500] if r.header("content-type").startswith("text") or secrets
                                else f"{len(r.raw)} octets, Content-Type {r.header('content-type')}", url=url))
            elif path.startswith("api"):
                ctx.data.setdefault("api_paths", []).append(url)
            else:
                ctx.data.setdefault("found_paths", []).append(url)
            if secrets:
                out.append(vuln("cleartext_secret", f"Secrets en clair dans /{path}",
                                description="Mots de passe / clés lisibles directement.",
                                evidence="\n".join(l for l in body.splitlines() if SECRET_RE.search(l))[:800],
                                url=url))

        ctx.data.setdefault("post_endpoints", []).extend(post_endpoints)
        ctx.data.setdefault("protected_paths", []).extend(protected)
        summary = [f"{r.status} /{p}" for p, r in found]
        out.append(info(f"Forced browsing : {len(found)} chemin(s) trouvé(s) sur {len(paths)} testés",
                        "Chemins existants (hors 404), transmis aux modules suivants.",
                        "\n".join(summary)))
        return out
