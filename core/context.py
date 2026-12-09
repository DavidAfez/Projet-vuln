"""
Contexte partagé d'un scan + crawler web.

C'est la pièce qui permet l'ENCHAÎNEMENT D'ATTAQUES : chaque module lit et
enrichit le même objet ScanContext, transmis par le moteur dans
options["_context"] (la signature run(self, target, options) ne change pas).

Exemples d'enchaînement :
  port_scanner  -> découvre les services HTTP          -> context.web_bases
  web_recon     -> crawl : pages, formulaires, params  -> context.sitemap
  injection     -> teste chaque paramètre découvert    (plus de param codé en dur)
  brute_force   -> trouve admin/admin123               -> context.credentials
  auth_chain    -> se connecte avec ces identifiants et attaque la zone protégée

Si un module est lancé seul (sans moteur), get_context() fabrique un contexte
local : tout continue de fonctionner, juste sans les données des autres.
"""

import re
import threading
import time
import urllib.parse
from html.parser import HTMLParser

from core.http import HttpClient, base_url

COMMON_WEB_PORTS = [80, 443, 5000, 8080, 8443, 8888, 3000, 8000]


# --------------------------------------------------------------------------
# Parsing HTML (html.parser de la stdlib, pas de BeautifulSoup)
# --------------------------------------------------------------------------
class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.scripts, self.comments = [], [], [], []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("iframe", "frame", "img") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "script":
            self.scripts.append({"src": a.get("src", ""), "integrity": a.get("integrity", "")})
        elif tag == "form":
            self._form = {"action": a.get("action", ""),
                          "method": (a.get("method") or "get").lower(),
                          "inputs": []}
        elif tag in ("input", "textarea", "select", "button") and self._form is not None:
            if a.get("name"):
                self._form["inputs"].append({
                    "name": a["name"],
                    "type": (a.get("type") or ("textarea" if tag == "textarea" else "text")).lower(),
                    "value": a.get("value", ""),
                })

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_comment(self, data):
        if data.strip():
            self.comments.append(data.strip())


def parse_page(html: str):
    p = _PageParser()
    try:
        p.feed(html)
        p.close()
    except Exception:
        pass
    if p._form is not None:          # formulaire non fermé
        p.forms.append(p._form)
    return p


class SiteMap:
    """Ce que le crawler a découvert sur une application web."""

    def __init__(self, base):
        self.base = base
        self.pages = {}          # url -> status
        self.forms = []          # {page, url, method, inputs}
        self.params = {}         # url sans query -> set(noms de paramètres)
        self.scripts = []
        self.comments = []
        self.disallowed = []     # chemins de robots.txt

    def endpoints(self):
        """Liste [(url, méthode, {param: valeur_par_défaut})] à tester."""
        out = []
        for url, names in self.params.items():
            out.append((url, "get", {n: "1" for n in sorted(names)}))
        for f in self.forms:
            fields = {i["name"]: i["value"] or _default_value(i) for i in f["inputs"]
                      if i["type"] not in ("submit", "button", "image", "reset")}
            if fields:
                out.append((f["url"], f["method"], fields))
        return out

    def to_dict(self):
        return {"base": self.base, "pages": len(self.pages), "forms": len(self.forms),
                "parameters": sum(len(v) for v in self.params.values())}


def _default_value(inp):
    t, n = inp["type"], inp["name"].lower()
    if t == "email" or "mail" in n:
        return "test@example.com"
    if t == "number" or n in ("id", "qty", "quantity"):
        return "1"
    if t == "password":
        return "Password123!"
    return "test"


def crawl(base: str, client: HttpClient, max_pages=60, log=None, seeds=None) -> SiteMap:
    """Parcours en largeur des pages du même hôte."""
    sm = SiteMap(base)
    origin = urllib.parse.urlsplit(base)
    queue = ["/"] + list(seeds or [])

    # robots.txt : souvent une mine d'or (chemins « cachés »)
    r = client.get(base + "/robots.txt")
    if r.status == 200 and "text/html" not in r.header("content-type"):
        for line in r.text.splitlines():
            m = re.match(r"\s*(dis)?allow\s*:\s*(\S+)", line, re.I)
            if m and m.group(2) != "/":
                path = m.group(2).replace("*", "")
                sm.disallowed.append(path)
                queue.append(path)
    r = client.get(base + "/sitemap.xml")
    if r.status == 200:
        for loc in re.findall(r"<loc>\s*([^<]+)</loc>", r.text):
            queue.append(loc)

    seen = set()
    while queue and len(sm.pages) < max_pages:
        link = queue.pop(0)
        url = urllib.parse.urljoin(base + "/", link)
        parts = urllib.parse.urlsplit(url)
        if (parts.scheme, parts.hostname, parts.port) != (origin.scheme, origin.hostname, origin.port):
            continue
        if any(url.lower().endswith(ext) for ext in (".png", ".jpg", ".gif", ".css", ".ico", ".zip", ".pdf")):
            continue
        clean = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if parts.query:
            names = {k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)}
            sm.params.setdefault(clean, set()).update(names)
        key = clean + "?" + "&".join(sorted(urllib.parse.parse_qs(parts.query).keys()))
        if key in seen or any(x in parts.path.lower() for x in ("logout", "delete")):
            continue
        seen.add(key)

        resp = client.get(url)
        sm.pages[url] = resp.status
        if log:
            log(f"crawl {resp.status} {url}")
        if resp.status == 0 or "html" not in resp.header("content-type", "text/html"):
            continue
        page = parse_page(resp.text)
        sm.scripts.extend(page.scripts)
        sm.comments.extend(page.comments)
        for f in page.forms:
            action = urllib.parse.urljoin(url, f["action"] or url)
            action = action.split("#")[0]
            sig = (action.split("?")[0], f["method"], tuple(sorted(i["name"] for i in f["inputs"])))
            if not any((x["url"], x["method"], tuple(sorted(i["name"] for i in x["inputs"]))) == sig
                       for x in sm.forms):
                sm.forms.append({"page": url, "url": action.split("?")[0],
                                 "method": f["method"], "inputs": f["inputs"]})
        for href in page.links:
            if href.startswith(("javascript:", "mailto:", "#")):
                continue
            queue.append(urllib.parse.urljoin(url, href))
    return sm


# --------------------------------------------------------------------------
# Contexte de scan
# --------------------------------------------------------------------------
class ScanContext:
    def __init__(self, target: str, log_callback=None, excluded_ports=None, hostname=None):
        self.target = target
        # nom d'hôte d'origine (avant résolution DNS), utile pour TLS/SNI et Host:
        self.hostname = hostname or target
        self.lock = threading.RLock()
        self.log_callback = log_callback
        self.open_ports = []           # [int]
        self.services = {}             # port -> {"name", "banner", "version"}
        self.web_bases = []            # ["http://127.0.0.1:5000", ...]
        self.sitemaps = {}             # base -> SiteMap
        self.credentials = []          # [{"url", "username", "password", "cookies"}]
        self.tokens = []               # JWT découverts
        self.excluded_ports = set(excluded_ports or [])
        self.data = {}                 # stockage libre entre modules
        self.started = time.time()
        self.cancelled = False

    def log(self, msg: str, level: str = "info"):
        if self.log_callback:
            try:
                self.log_callback(msg, level)
            except Exception:
                pass

    # ----- services web -----
    def add_web_base(self, url: str):
        with self.lock:
            if url not in self.web_bases:
                self.web_bases.append(url)

    def get_web_bases(self, options: dict, client: HttpClient = None):
        """
        Où sont les applis web de la cible ?
          1. port imposé dans les options du module
          2. services HTTP découverts par port_scanner (enchaînement)
          3. sinon on sonde nous-mêmes quelques ports web classiques
        """
        if options.get("port"):
            scheme = options.get("scheme", "https" if int(options["port"]) in (443, 8443) else "http")
            return [base_url(self.hostname, int(options["port"]), scheme)]
        with self.lock:
            if self.web_bases:
                return list(self.web_bases)
            client = client or HttpClient(timeout=2)
            for port in COMMON_WEB_PORTS:
                if port in self.excluded_ports:
                    continue
                for scheme in (("https", "http") if port in (443, 8443) else ("http",)):
                    url = base_url(self.hostname, port, scheme)
                    if client.get(url + "/").status:
                        self.add_web_base(url)
                        break
            return list(self.web_bases)

    def get_sitemap(self, base: str, client: HttpClient = None, max_pages=60) -> SiteMap:
        with self.lock:
            if base not in self.sitemaps:
                self.log(f"Exploration (crawl) de {base}")
                self.sitemaps[base] = crawl(base, client or HttpClient(), max_pages)
                self.log(f"{base} : {self.sitemaps[base].to_dict()}")
            return self.sitemaps[base]

    def add_credentials(self, url, username, password, cookies=None):
        with self.lock:
            self.credentials.append({"url": url, "username": username,
                                     "password": password, "cookies": dict(cookies or {})})

    def summary(self):
        return {
            "open_ports": self.open_ports,
            "services": {str(k): v for k, v in self.services.items()},
            "web_applications": self.web_bases,
            "sitemaps": {k: v.to_dict() for k, v in self.sitemaps.items()},
            "credentials_found": [{"url": c["url"], "username": c["username"]}
                                  for c in self.credentials],
        }


def get_context(options: dict, target: str) -> ScanContext:
    ctx = options.get("_context")
    if ctx is None:
        ctx = ScanContext(target)
        options["_context"] = ctx
    return ctx
