"""
CIBLE DE TEST — « VulnShop », application web volontairement vulnérable.

Elle sert UNIQUEMENT à tester l'outil sans attaquer de vraie machine :
on la lance en localhost, puis on pointe l'outil sur 127.0.0.1.

    python test_target/vulnerable_app.py

Couverture OWASP Top 10 2025 (cours Lecture 3) :
  A01 Broken Access Control  : IDOR /api/users/<id>, /admin protégé par un
                               cookie « role » modifiable, PUT/DELETE sans auth,
                               path traversal /download, open redirect, SSRF
  A02 Misconfiguration       : aucun en-tête de sécurité, CORS qui reflète
                               l'Origin, .git/.env/backup exposés, listing de
                               répertoire, page /debug, TRACE, XXE
  A03 Supply chain           : bannières Apache 2.4.49 / PHP 7.4.3 /
                               jQuery 1.8.3 (versions avec CVE connues)
  A04 Cryptographic failures : HTTP sans TLS, hash MD5 non salé, JWT signé
                               avec « secret » et acceptant alg=none
  A05 Injection              : SQLi (vraie base SQLite) sur /product et le
                               login, XSS réfléchi /search, XSS stocké
                               /guestbook, injection de commande /ping, SSTI /hello
  A06 Insecure design        : prix et quantité fournis par le client /checkout
  A07 Authentication         : mots de passe faibles, pas de rate limiting,
                               énumération d'utilisateurs, session prédictible
  A08 Integrity              : cookie « role » non signé, scripts sans SRI
  A09 Logging & alerting     : aucune réaction aux échecs de connexion répétés
  A10 Exceptional conditions : traces Python complètes renvoyées sur erreur (/calc)

+ services réseau factices : FTP vsFTPd 2.3.4 (2121), SSH OpenSSH 7.2p2 (2222),
  Redis sans authentification (6379), UDP « DNS » (5300).

SÉCURITÉ DU POSTE : les vulnérabilités dangereuses pour la machine qui héberge
la cible (injection de commande, SSTI, XXE, SSRF, path traversal) sont
SIMULÉES : aucune commande n'est exécutée, aucun fichier réel n'est lu
(tout passe par le faux système de fichiers test_target/sandbox_fs/).

⚠️ Ne JAMAIS déployer ça en ligne. C'est un bac à sable local.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import socketserver
import sqlite3
import threading
import time
import traceback

from flask import Flask, request, redirect, make_response, jsonify
from werkzeug.exceptions import HTTPException
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)

# Bannière « Server » d'un Apache 2.4.49 (CVE-2021-41773, path traversal / RCE)
WSGIRequestHandler.server_version = "Apache/2.4.49 (Unix) OpenSSL/1.0.2k"
WSGIRequestHandler.sys_version = ""

HERE = os.path.dirname(os.path.abspath(__file__))
SANDBOX = os.path.join(HERE, "sandbox_fs")
WEBROOT = os.path.join(SANDBOX, "var", "www", "files")
JWT_SECRET = "secret"                     # A04 : secret faible
FAKE_SECRET_KEY = "dev-key-123456"


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()   # A04 : hash rapide non salé


USERS = [
    # id, username, password, role, email
    (1, "admin", "admin123", "admin", "admin@vulnshop.local"),
    (2, "alice", "password1", "user", "alice@vulnshop.local"),
    (3, "bob", "Tr0ub4dor&3-horse-battery", "user", "bob@vulnshop.local"),
    (4, "guest", "guest", "user", "guest@vulnshop.local"),
]
PRODUCTS = [
    (1, "Clavier mécanique", 89.9, "Switchs rouges"),
    (2, "Souris gamer", 49.9, "16000 DPI"),
    (3, "Écran 27 pouces", 299.0, "QHD 165 Hz"),
]
GUESTBOOK = [("alice", "Super boutique !")]
LOCK = threading.Lock()


def db():
    """Base SQLite en mémoire recréée à chaque requête (simple et sans état)."""
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE users (id INTEGER, username TEXT, password_md5 TEXT, role TEXT, email TEXT)")
    con.execute("CREATE TABLE products (id INTEGER, name TEXT, price REAL, description TEXT)")
    con.executemany("INSERT INTO users VALUES (?,?,?,?,?)",
                    [(i, u, md5(p), r, e) for i, u, p, r, e in USERS])
    con.executemany("INSERT INTO products VALUES (?,?,?,?)", PRODUCTS)
    return con


def page(title, body):
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{title}</title>
<script src="https://code.jquery.com/jquery-1.8.3.min.js"></script>
<!-- TODO retirer avant la prod : compte de test guest/guest -->
</head><body style="font-family:sans-serif;max-width:800px;margin:auto">
<nav><a href="/">Accueil</a> | <a href="/products">Produits</a> | <a href="/search?q=clavier">Recherche</a> |
<a href="/guestbook">Livre d'or</a> | <a href="/download?file=welcome.txt">Fichiers</a> |
<a href="/ping?host=127.0.0.1">Ping</a> | <a href="/hello?name=visiteur">Hello</a> |
<a href="/calc?n=10">Calcul</a> | <a href="/checkout">Panier</a> | <a href="/login">Connexion</a></nav>
<h1>{title}</h1>{body}</body></html>"""


def current_user():
    sid = request.cookies.get("sessionid", "")
    try:
        name = base64.b64decode(sid).decode()          # A07 : session prédictible
    except Exception:
        return None
    return next((u for u in USERS if u[1] == name), None)


# ---------------------------------------------------------------------------
# En-têtes : version des composants exposée, CORS permissif, aucun en-tête
# de sécurité (A02 / A03)
# ---------------------------------------------------------------------------
@app.after_request
def headers(resp):
    resp.headers["X-Powered-By"] = "PHP/7.4.3"
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.errorhandler(Exception)
def on_error(exc):
    # A10 : la trace complète part chez le client
    if isinstance(exc, HTTPException):
        return exc
    # (les chemins réels du poste sont remplacés par des chemins Linux factices)
    frames = traceback.extract_tb(exc.__traceback__)[-1:]
    lines = [f'  File "/var/www/vulnshop/{os.path.basename(f.filename)}", line {f.lineno}, '
             f'in {f.name}\n    {f.line}' for f in frames]
    return ("<h1>Internal Server Error</h1><pre>Traceback (most recent call last):\n"
            + "\n".join(lines) + f"\n{type(exc).__name__}: {exc}\n\n"
            "Flask 1.1.2 / Werkzeug debug mode: on</pre>", 500)


@app.route("/", methods=["GET", "TRACE"])
def home():
    if request.method == "TRACE":            # A02 : TRACE renvoie la requête
        raw = f"TRACE / HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in request.headers)
        return raw, 200, {"Content-Type": "message/http"}
    return page("VulnShop (cible de test)", """
      <p>Boutique de démonstration volontairement vulnérable.</p>
      <ul><li><a href="/product?id=1">Produit 1</a></li>
      <li><a href="/profile">Mon profil</a></li>
      <li><a href="/redirect?url=/products">Promotions</a></li>
      <li><a href="/fetch?url=http://example.com/stock.json">Stock fournisseur</a></li>
      <li><a href="/api/users/2">API utilisateurs</a></li></ul>""")


@app.route("/robots.txt")
def robots():
    return ("User-agent: *\nDisallow: /admin\nDisallow: /debug\n"
            "Disallow: /backup.zip\nDisallow: /uploads/\n", 200, {"Content-Type": "text/plain"})


# ---------------------------------------------------------------------------
# A07 / A05 : login injectable, énumération, pas de rate limiting
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("csrf_token") != request.cookies.get("csrf"):
            return "CSRF token invalide", 400
        user = request.form.get("username", "")
        pwd = request.form.get("password", "")
        con = db()
        exists = con.execute("SELECT 1 FROM users WHERE username = ?", (user,)).fetchone()
        # concaténation directe -> injection SQL (admin' --)
        query = (f"SELECT id, username, role FROM users WHERE username = '{user}' "
                 f"AND password_md5 = '{md5(pwd)}'")
        try:
            row = con.execute(query).fetchone()
        except sqlite3.Error as e:
            return f"Erreur SQL : {e}<br>Requête : {query}", 500
        if row:
            resp = redirect("/dashboard")
            resp.set_cookie("sessionid", base64.b64encode(row[1].encode()).decode())
            resp.set_cookie("role", row[2])
            return resp
        if not exists and "'" not in user:
            return page("Connexion", "<p>Login failed: unknown user</p>"), 401
        return page("Connexion", "<p>Login failed: incorrect password</p>"), 401
    token = secrets.token_hex(8)
    resp = make_response(page("Connexion", f"""
      <form method="post" action="/login">
        <input type="hidden" name="csrf_token" value="{token}">
        <input name="username" placeholder="user">
        <input name="password" type="password" placeholder="password">
        <button>Se connecter</button>
      </form>"""))
    resp.set_cookie("csrf", token)
    return resp


@app.route("/logout")
def logout():
    resp = redirect("/")
    resp.delete_cookie("sessionid")
    resp.delete_cookie("role")
    return resp


@app.route("/dashboard")
def dashboard():
    u = current_user()
    if not u:
        return redirect("/login")
    return page("Espace membre", f"<p>Bienvenue {u[1]} (zone protégée).</p>"
                f"<a href='/profile'>Profil</a> | <a href='/admin'>Administration</a> | "
                f"<a href='/orders?id=1001'>Mes commandes</a> | <a href='/logout'>Déconnexion</a>")


@app.route("/profile", methods=["GET", "POST"])
def profile():
    u = current_user()
    if not u:
        return redirect("/login")
    msg = ""
    if request.method == "POST":                        # pas de jeton CSRF
        msg = f"<p>E-mail mis à jour : {request.form.get('email', '')}</p>"
    return page("Profil", f"""{msg}
      <form method="post" action="/profile">
        <input name="email" value="{u[4]}"><button>Modifier</button></form>""")


@app.route("/orders")
def orders():
    if not current_user():
        return redirect("/login")
    oid = request.args.get("id", "1001")
    return page("Commande", f"<p>Commande {oid} : 129.90 EUR - client alice@vulnshop.local</p>")


@app.route("/admin")
def admin():
    # A01/A08 : le rôle est lu dans un cookie que le client contrôle
    if request.cookies.get("role") != "admin":
        return page("Accès refusé", "<p>Réservé aux administrateurs.</p>"), 403
    rows = "".join(f"<li>{u[1]} - {u[4]} - {u[3]}</li>" for u in USERS)
    return page("Administration", f"<p>Panneau d'administration</p><ul>{rows}</ul>")


# ---------------------------------------------------------------------------
# A05 Injection
# ---------------------------------------------------------------------------
@app.route("/products")
def products():
    items = "".join(f"<li><a href='/product?id={p[0]}'>{p[1]}</a> - {p[2]} EUR</li>" for p in PRODUCTS)
    return page("Produits", f"<ul>{items}</ul>")


@app.route("/product")
def product():
    pid = request.args.get("id", "1")
    query = f"SELECT name, price, description FROM products WHERE id = {pid}"
    try:
        rows = db().execute(query).fetchall()
    except sqlite3.Error as e:
        return f"SQLite error: {e} near \"{pid}\"<br>Query: {query}", 500
    if not rows:
        return page("Produit", "<p>Aucun produit.</p>"), 404
    items = "".join(f"<li>{r[0]} - {r[1]} EUR - {r[2]}</li>" for r in rows)
    return page("Produit", f"<ul>{items}</ul>")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = db().execute("SELECT name FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    res = "".join(f"<li>{r[0]}</li>" for r in rows) or "<li>Aucun résultat</li>"
    return page("Recherche", f"""<form action="/search"><input name="q" value="{q}"><button>OK</button></form>
      <p>Résultats pour : {q}</p><ul>{res}</ul>""")


@app.route("/guestbook", methods=["GET", "POST"])
def guestbook():
    if request.method == "POST":
        with LOCK:
            GUESTBOOK.append((request.form.get("name", "anonyme")[:200],
                              request.form.get("message", "")[:500]))
            del GUESTBOOK[:-30]
    msgs = "".join(f"<div class='msg'><b>{n}</b> : {m}</div>" for n, m in GUESTBOOK)
    return page("Livre d'or", f"""{msgs}
      <form method="post" action="/guestbook"><input name="name" placeholder="nom">
      <textarea name="message"></textarea><button>Publier</button></form>""")


FAKE_CMDS = {
    "id": "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
    "whoami": "www-data",
    "uname": "Linux vulnshop 5.15.0-91-generic x86_64 GNU/Linux",
    "hostname": "vulnshop",
    "cat /etc/passwd": open(os.path.join(SANDBOX, "etc", "passwd")).read(),
}


@app.route("/ping")
def ping():
    """Injection de commande SIMULÉE : rien n'est exécuté sur la machine."""
    host = request.args.get("host", "127.0.0.1")
    out = [f"PING {re.split(r'[;|&`$]', host)[0].strip()} 56(84) bytes of data.",
           "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.05 ms"]
    for cmd in re.split(r";|\|\||\||&&|`|\$\(", host)[1:]:
        cmd = cmd.strip().rstrip(")`").strip()
        if cmd.startswith("echo "):
            out.append(cmd[5:].strip("'\""))
        elif cmd.startswith("sleep "):
            try:
                time.sleep(min(float(cmd.split()[1]), 6))
            except (ValueError, IndexError):
                pass
        else:
            out.append(FAKE_CMDS.get(cmd, f"sh: 1: {cmd.split(' ')[0]}: not found"))
    return page("Ping", "<pre>" + "\n".join(out) + "</pre>")


@app.route("/hello")
def hello():
    """SSTI SIMULÉE : seules l'arithmétique et {{config}} sont « évaluées »."""
    name = request.args.get("name", "visiteur")

    def render(m):
        expr = m.group(1).strip()
        if re.fullmatch(r"[\d\s+\-*/()]+", expr) and len(expr) < 40:
            try:
                return str(eval(expr, {"__builtins__": {}}))   # chiffres uniquement
            except Exception:
                return ""
        if expr.startswith("config"):
            return f"&lt;Config {{'SECRET_KEY': '{FAKE_SECRET_KEY}', 'DEBUG': True}}&gt;"
        return ""
    return page("Hello", f"<p>Hello {re.sub(r'{{(.*?)}}', render, name)} !</p>")


def sandbox_read(path):
    full = os.path.normpath(os.path.join(SANDBOX, path.lstrip("/")))
    if not full.startswith(SANDBOX) or not os.path.isfile(full):
        return None
    with open(full, encoding="utf-8", errors="replace") as f:
        return f.read()


@app.route("/download")
def download():
    """Path traversal : aucune vérification... mais confiné au faux FS."""
    name = request.args.get("file", "welcome.txt")
    path = name if name.startswith("/") else "var/www/files/" + name
    parts = []                      # résolution façon Unix : "/.." reste "/"
    for p in path.replace("\\", "/").split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts:
                parts.pop()
        else:
            parts.append(p)
    content = sandbox_read("/".join(parts))
    if content is None:
        return f"Fichier introuvable : {name}", 404
    return content, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/api/stock", methods=["POST"])
def stock():
    """XXE SIMULÉE : les entités SYSTEM file:// sont résolues dans le faux FS."""
    xml = request.get_data(as_text=True)
    entities = dict(re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file://([^"]+)"\s*>', xml))
    for name, path in entities.items():
        xml = xml.replace(f"&{name};", sandbox_read(path) or "")
    m = re.search(r"<productId>(.*?)</productId>", xml, re.S)
    if not m:
        return "XML invalide : <productId> attendu", 400
    pid = m.group(1).strip()
    if not pid.isdigit():
        return f"Produit invalide : {pid}", 400
    return f"Stock du produit {pid} : 42 unités"


# ---------------------------------------------------------------------------
# A01 : IDOR, méthodes dangereuses, open redirect, SSRF
# ---------------------------------------------------------------------------
@app.route("/api/users/<int:uid>", methods=["GET", "PUT", "DELETE"])
def api_user(uid):
    u = next((u for u in USERS if u[0] == uid), None)
    if not u:
        return jsonify({"error": "not found"}), 404
    if request.method == "DELETE":
        return jsonify({"status": "deleted", "id": uid})          # (simulé)
    if request.method == "PUT":
        return jsonify({"status": "updated", "id": uid, "data": request.get_json(silent=True)})
    return jsonify({"id": u[0], "username": u[1], "email": u[4], "role": u[3],
                    "password_md5": md5(u[2])})


@app.route("/redirect")
def open_redirect():
    return redirect(request.args.get("url", "/"))


@app.route("/fetch")
def fetch():
    """SSRF SIMULÉE : aucune requête réelle ; on imite un service interne."""
    url = request.args.get("url", "")
    m = re.match(r"\w+://([^/:]+)", url)
    host = m.group(1) if m else ""
    if host in ("127.0.0.1", "localhost", "0.0.0.0", "169.254.169.254", "internal"):
        if "169.254.169.254" in url:
            return ('{"Code":"Success","AccessKeyId":"ASIAFAKEKEY","SecretAccessKey":"fake/secret",'
                    '"Token":"internal-metadata"}', 200, {"Content-Type": "application/json"})
        return page("Fetch", "<pre>Internal admin service - redis: up - db: up</pre>")
    return page("Fetch", f"<pre>Ressource {url} récupérée (simulation)</pre>")


# ---------------------------------------------------------------------------
# A04 : JWT faible
# ---------------------------------------------------------------------------
def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_encode(payload):
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64u(json.dumps(payload).encode())
    sig = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64u(sig)}"


def jwt_decode(token):
    try:
        h, p, s = token.split(".")
        header = json.loads(b64u_dec(h))
        payload = json.loads(b64u_dec(p))
    except Exception:
        return None
    if header.get("alg", "").lower() == "none":        # accepte alg=none !
        return payload
    sig = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return payload if hmac.compare_digest(b64u(sig), s) else None


@app.route("/api/token", methods=["POST"])
def api_token():
    data = request.get_json(silent=True) or request.form
    u = next((u for u in USERS if u[1] == data.get("username") and u[2] == data.get("password")), None)
    if not u:
        return jsonify({"error": "invalid credentials"}), 401
    return jsonify({"token": jwt_encode({"sub": u[1], "role": u[3], "iat": int(time.time())})})


@app.route("/api/me")
def api_me():
    tok = request.headers.get("Authorization", "").replace("Bearer ", "")
    payload = jwt_decode(tok)
    if not payload:
        return jsonify({"error": "token required"}), 401
    return jsonify({"user": payload.get("sub"), "role": payload.get("role")})


@app.route("/api/admin/stats")
def api_admin():
    payload = jwt_decode(request.headers.get("Authorization", "").replace("Bearer ", ""))
    if not payload:
        return jsonify({"error": "token required"}), 401
    if payload.get("role") != "admin":
        return jsonify({"error": "admin only"}), 403
    return jsonify({"users": len(USERS), "revenue": 15420.5, "secret_flag": "FLAG{jwt_pwned}"})


# ---------------------------------------------------------------------------
# A06 : logique métier côté client
# ---------------------------------------------------------------------------
@app.route("/checkout", methods=["GET", "POST"])
def checkout():
    if request.method == "POST":
        qty = int(request.form.get("quantity", "1"))
        price = float(request.form.get("price", "89.9"))
        return page("Commande", f"<p>Commande confirmée : {qty} x {price} EUR = "
                    f"total {qty * price:.2f} EUR</p>")
    return page("Panier", """<form method="post" action="/checkout">
      Clavier mécanique <input type="hidden" name="price" value="89.9">
      <input type="number" name="quantity" value="1"><button>Commander</button></form>""")


@app.route("/calc")
def calc():
    n = request.args.get("n", "10")
    return page("Calcul", f"<p>100 / {n} = {100 / int(n)}</p>")    # pas de validation


# ---------------------------------------------------------------------------
# A02 : fichiers sensibles et debug
# ---------------------------------------------------------------------------
@app.route("/.git/HEAD")
def git_head():
    return "ref: refs/heads/main\n", 200, {"Content-Type": "text/plain"}


@app.route("/.git/config")
def git_config():
    return ("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n"
            "\turl = https://deploy:ghp_FAKETOKEN123@github.com/vulnshop/shop.git\n",
            200, {"Content-Type": "text/plain"})


@app.route("/.env")
def dotenv():
    return (f"APP_ENV=production\nDEBUG=true\nSECRET_KEY={FAKE_SECRET_KEY}\n"
            "DB_HOST=127.0.0.1\nDB_USER=root\nDB_PASSWORD=toor\n", 200, {"Content-Type": "text/plain"})


@app.route("/backup.zip")
def backup():
    return b"PK\x03\x04" + b"\x00" * 26 + b"db.sql", 200, {"Content-Type": "application/zip"}


@app.route("/debug")
def debug():
    return page("Debug console", f"<pre>DEBUG = True\nSECRET_KEY = {FAKE_SECRET_KEY}\n"
                f"DATABASE_URL = mysql://root:toor@127.0.0.1/shop\nPython 3.8.10\nWerkzeug debugger</pre>")


@app.route("/uploads/")
def uploads():
    files = os.listdir(os.path.join(SANDBOX, "var", "www", "uploads"))
    items = "".join(f'<li><a href="/uploads/{f}">{f}</a></li>' for f in files)
    return f"<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><ul>{items}</ul></body></html>"


@app.route("/uploads/<name>")
def upload_file(name):
    content = sandbox_read(f"var/www/uploads/{name}")
    return (content, 200, {"Content-Type": "text/plain"}) if content else ("Not found", 404)


# ---------------------------------------------------------------------------
# Services réseau factices (bannières de versions vulnérables connues)
# ---------------------------------------------------------------------------
class _Banner(socketserver.BaseRequestHandler):
    banner = b""
    reply = None

    def handle(self):
        try:
            if self.banner:
                self.request.sendall(self.banner)
            self.request.settimeout(2)
            data = self.request.recv(1024)
            if data and self.reply:
                self.request.sendall(self.reply(data))
        except OSError:
            pass


def _redis_reply(data):
    if b"PING" in data.upper():
        return b"+PONG\r\n"
    if b"INFO" in data.upper():
        return b"$60\r\n# Server\r\nredis_version:4.0.9\r\nos:Linux 5.15.0 x86_64\r\n\r\n"
    return b"-ERR unknown command\r\n"


SERVICES = {
    2121: (b"220 (vsFTPd 2.3.4)\r\n", lambda d: b"331 Please specify the password.\r\n"),
    2222: (b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n", None),
    6379: (b"", _redis_reply),
}


def start_fake_services():
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    for port, (banner, reply) in SERVICES.items():
        handler = type(f"H{port}", (_Banner,), {"banner": banner, "reply": staticmethod(reply) if reply else None})
        try:
            srv = socketserver.ThreadingTCPServer(("127.0.0.1", port), handler)
        except OSError:
            print(f"  [!] port {port} déjà utilisé, service factice ignoré")
            continue
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"  [+] service factice sur 127.0.0.1:{port} -> {banner.strip().decode() or 'Redis'}")

    def udp_dns():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 5300))
        except OSError:
            return
        while True:
            try:
                data, addr = s.recvfrom(512)
                s.sendto(data[:2] + b"\x81\x80" + data[4:], addr)   # réponse DNS minimale
            except OSError:
                continue
    threading.Thread(target=udp_dns, daemon=True).start()
    print("  [+] service UDP factice sur 127.0.0.1:5300 (DNS)")


if __name__ == "__main__":
    print("VulnShop - cible vulnérable de démonstration (localhost uniquement)")
    start_fake_services()
    # Tourne sur le port 5000, en localhost uniquement.
    app.run(host="127.0.0.1", port=5000, threaded=True)
