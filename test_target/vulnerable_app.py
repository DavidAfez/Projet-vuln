"""
CIBLE DE TEST — application web volontairement vulnérable.

Elle sert UNIQUEMENT à tester votre outil sans attaquer de vraie machine :
vous la lancez en localhost, puis vous pointez l'outil sur 127.0.0.1.

Vulnérabilités volontaires (pour que vos modules trouvent quelque chose) :
  - login avec mots de passe faibles (admin/admin123) et sans rate limiting
  - message d'erreur fixe "incorrect" (le brute force s'en sert comme marqueur)
  - paramètre ?id= injectable qui renvoie une pseudo-erreur SQL
  - paramètre ?q= réfléchi sans échappement (XSS)
  - aucun en-tête de sécurité

⚠️ Ne JAMAIS déployer ça en ligne. C'est un bac à sable local.
"""

from flask import Flask, request, redirect, make_response

app = Flask(__name__)

# "Base de données" factice
USERS = {"admin": "admin123"}


@app.route("/")
def home():
    return "<h1>Vulnerable Shop (cible de test)</h1><a href='/login'>Login</a>"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        pwd = request.form.get("password", "")
        if USERS.get(user) == pwd:
            return redirect("/dashboard")
        # message d'échec fixe -> marqueur pour le module brute_force
        return "Login failed: incorrect username or password", 401
    return """
      <form method="post">
        <input name="username" placeholder="user">
        <input name="password" type="password" placeholder="password">
        <button>Se connecter</button>
      </form>"""


@app.route("/dashboard")
def dashboard():
    return "<h1>Espace admin</h1>Bienvenue (zone protégée)."


@app.route("/product")
def product():
    # Paramètre 'id' volontairement "injectable"
    pid = request.args.get("id", "")
    if "'" in pid:  # simule une erreur SQL quand on injecte une quote
        return "You have an error in your SQL syntax near " + pid, 500
    return f"Produit {pid}"


@app.route("/search")
def search():
    # Paramètre 'q' réfléchi sans échappement -> XSS
    q = request.args.get("q", "")
    return f"<p>Résultats pour : {q}</p>"


if __name__ == "__main__":
    # Tourne sur le port 5000, en localhost uniquement.
    app.run(host="127.0.0.1", port=5000)
