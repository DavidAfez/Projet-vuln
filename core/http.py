"""
Client HTTP maison (bibliothèque standard uniquement : http.client).

Pourquoi ne pas utiliser `requests` ? La consigne demande de ne pas reposer
sur des outils d'attaque existants ; on reste donc au plus près du protocole :
on construit nous-mêmes la requête (méthode, en-têtes, corps), on gère les
cookies et les redirections à la main. C'est aussi plus pédagogique pour la
soutenance : on voit exactement ce qui part sur le réseau.

Fonctionnalités :
  - toutes les méthodes (GET, POST, PUT, DELETE, TRACE, OPTIONS...)
  - cookies conservés entre les requêtes (session) -> nécessaire pour
    enchaîner login puis pages protégées
  - redirections suivies ou non (pour détecter les 302 de login réussi)
  - mesure du temps de réponse (tests time-based, DoS)
  - jamais d'exception : une erreur réseau donne status=0 + error
"""

import http.client
import json as _json
import ssl
import time
import urllib.parse
from http.cookies import SimpleCookie

DEFAULT_UA = "AutoAttackSim/1.0 (ISEP security project)"


class Response:
    def __init__(self, url, status=0, reason="", headers=None, raw=b"",
                 elapsed=0.0, error=""):
        self.url = url
        self.status = status
        self.reason = reason
        self.headers = headers or []      # liste de (nom, valeur)
        self.raw = raw
        self.elapsed = elapsed
        self.error = error
        self.history = []                 # réponses intermédiaires (redirections)

    @property
    def text(self) -> str:
        return self.raw.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def header(self, name, default=""):
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return default

    def header_all(self, name):
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    def headers_dict(self):
        d = {}
        for k, v in self.headers:
            d.setdefault(k.lower(), v)
        return d

    def dump_headers(self):
        return "\n".join(f"{k}: {v}" for k, v in self.headers)

    def __repr__(self):
        return f"<Response {self.status} {self.url}>"


class HttpClient:
    def __init__(self, timeout=5.0, user_agent=DEFAULT_UA, cookies=None):
        self.timeout = timeout
        self.user_agent = user_agent
        self.cookies = dict(cookies or {})   # nom -> valeur
        self.request_count = 0
        self._ssl_ctx = ssl.create_default_context()
        # un scanner doit pouvoir parler à un certificat auto-signé
        self._ssl_ctx.check_hostname = False
        self._ssl_ctx.verify_mode = ssl.CERT_NONE

    # ------------------------------------------------------------------
    def clone(self):
        """Nouveau client avec une copie des cookies (sessions parallèles)."""
        return HttpClient(self.timeout, self.user_agent, self.cookies)

    def _store_cookies(self, resp):
        for raw in resp.header_all("set-cookie"):
            c = SimpleCookie()
            try:
                c.load(raw)
            except Exception:
                continue
            for name, morsel in c.items():
                if morsel["max-age"] == "0" or morsel.value == "":
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = morsel.value

    def request(self, method, url, params=None, data=None, json=None,
                headers=None, follow_redirects=False, max_redirects=5,
                timeout=None, send_cookies=True) -> Response:
        method = method.upper()
        if params:
            sep = "&" if "?" in url else "?"
            url = url + sep + urllib.parse.urlencode(params, doseq=True)

        body = None
        hdrs = {"User-Agent": self.user_agent, "Accept": "*/*",
                "Connection": "close"}
        if json is not None:
            body = _json.dumps(json).encode()
            hdrs["Content-Type"] = "application/json"
        elif isinstance(data, dict):
            body = urllib.parse.urlencode(data, doseq=True).encode()
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(data, str):
            body = data.encode()
        elif isinstance(data, bytes):
            body = data
        if send_cookies and self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if headers:
            hdrs.update(headers)

        history = []
        for _ in range(max_redirects + 1):
            resp = self._send(method, url, body, hdrs, timeout or self.timeout)
            self._store_cookies(resp)
            if send_cookies and self.cookies:
                hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            if follow_redirects and resp.status in (301, 302, 303, 307, 308):
                location = resp.header("location")
                if not location:
                    break
                nxt = urllib.parse.urljoin(url, location)
                # On ne quitte jamais l'hôte de départ : sinon on enverrait les
                # cookies de la cible à un site tiers, et on scannerait un hôte
                # que l'utilisateur n'a pas autorisé.
                if _origin(nxt) != _origin(url):
                    break
                history.append(resp)
                url = nxt
                if resp.status in (301, 302, 303):
                    method, body = "GET", None
                    hdrs.pop("Content-Type", None)
                continue
            break
        resp.history = history
        return resp

    def _send(self, method, url, body, headers, timeout) -> Response:
        self.request_count += 1
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        start = time.perf_counter()
        try:
            if parts.scheme == "https":
                conn = http.client.HTTPSConnection(host, port or 443, timeout=timeout,
                                                   context=self._ssl_ctx)
            else:
                conn = http.client.HTTPConnection(host, port or 80, timeout=timeout)
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            raw = r.read(2_000_000)   # on plafonne à 2 Mo
            resp = Response(url, r.status, r.reason, r.getheaders(), raw,
                            time.perf_counter() - start)
            conn.close()
            return resp
        except Exception as exc:
            return Response(url, 0, "", [], b"", time.perf_counter() - start,
                            error=f"{type(exc).__name__}: {exc}")

    # raccourcis
    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)


def _origin(url: str) -> str:
    """Nom d'hôte (la portée des cookies est le nom d'hôte, pas le port)."""
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def base_url(target: str, port: int, scheme: str = "http") -> str:
    default = 443 if scheme == "https" else 80
    if port == default:
        return f"{scheme}://{target}"
    return f"{scheme}://{target}:{port}"
