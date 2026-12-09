"""
Outils communs aux modules web : injecter une charge utile dans UN paramètre
d'un point d'entrée découvert par le crawler, en gardant les autres champs
valides (sinon l'appli rejette la requête avant d'atteindre le code vulnérable).

Gère aussi les jetons anti-CSRF : si le formulaire contient un champ caché
de type token, on recharge la page pour obtenir un jeton frais avant chaque
envoi (c'est ce qu'un navigateur ferait).
"""

import random
import re
import string
import urllib.parse

from core.context import parse_page
from core.http import HttpClient

CSRF_NAMES = re.compile(r"csrf|xsrf|token|authenticity|nonce", re.I)


def marker(prefix="aas"):
    """Chaîne unique et inoffensive pour repérer notre entrée dans la réponse."""
    return prefix + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def refresh_csrf(client: HttpClient, page_url: str, fields: dict) -> dict:
    """Recharge la page du formulaire et met à jour les champs de jeton."""
    tokens = [k for k in fields if CSRF_NAMES.search(k)]
    if not tokens or not page_url:
        return fields
    resp = client.get(page_url)
    for form in parse_page(resp.text).forms:
        for inp in form["inputs"]:
            if inp["name"] in tokens:
                fields[inp["name"]] = inp["value"]
    return fields


def send(client: HttpClient, url: str, method: str, fields: dict, param: str = None,
         payload: str = None, page_url: str = None, **kw):
    """Envoie la requête avec fields[param] = payload."""
    data = dict(fields)
    if param is not None:
        data[param] = payload
    if method.lower() == "post":
        data = refresh_csrf(client, page_url, data) if page_url else data
        if param is not None:
            data[param] = payload
        return client.post(url, data=data, **kw)
    return client.get(url, params=data, **kw)


def endpoint_list(sitemap):
    """
    Points d'entrée à tester, enrichis de la page source du formulaire
    (pour rafraîchir le CSRF) : [(url, method, fields, page_url)].
    """
    out = []
    for url, method, fields in sitemap.endpoints():
        page_url = None
        if method == "post":
            for f in sitemap.forms:
                if f["url"] == url:
                    page_url = f["page"]
                    break
        out.append((url, method, fields, page_url))
    return out


def injectable_params(fields: dict):
    """Paramètres à attaquer (on ne touche pas aux jetons CSRF)."""
    return [k for k in fields if not CSRF_NAMES.search(k)]


def short(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return p.path + ("?" + p.query if p.query else "")
