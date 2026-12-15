"""
Tests du module csrf_audit.

  - unitaires : la logique _check_form (quels formulaires sont signalés) sans
    aucun accès réseau ;
  - bout-en-bout : le module trouve bien les formulaires CSRF-ables semés dans
    VulnShop, et ne signale PAS le formulaire de connexion (couvert ailleurs).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.csrf_audit import CsrfAudit
from tests.conftest import run_module, vuln_ids, titles


def _form(method, url, fields):
    """fields = liste de (name, type)."""
    return {"method": method, "url": url,
            "inputs": [{"name": n, "type": t, "value": ""} for n, t in fields]}


# --------------------------------------------------------------------------
# Unitaires (pas de réseau)
# --------------------------------------------------------------------------
def test_post_sans_jeton_est_signale():
    m = CsrfAudit()
    res = m._check_form(_form("post", "http://x/note", [("text", "text")]))
    assert res is not None
    finding, _ = res
    assert finding.vuln_id == "csrf"
    assert finding.severity.value == "medium"


def test_champ_sensible_releve_la_gravite():
    m = CsrfAudit()
    res = m._check_form(_form("post", "http://x/profile",
                              [("email", "text"), ("bio", "text")]))
    assert res is not None
    assert res[0].severity.value == "high"


def test_formulaire_get_ignore():
    m = CsrfAudit()
    assert m._check_form(_form("get", "http://x/search", [("q", "text")])) is None


def test_formulaire_avec_jeton_ignore():
    m = CsrfAudit()
    # un champ dont le nom matche csrf/xsrf/token/... = protégé
    for token_name in ("csrf_token", "xsrf", "authenticity_token", "_token", "nonce"):
        f = _form("post", "http://x/a", [(token_name, "hidden"), ("msg", "text")])
        assert m._check_form(f) is None, token_name


def test_formulaire_login_ignore():
    # un champ password => formulaire d'auth, laissé à brute_force (no_csrf_login)
    m = CsrfAudit()
    f = _form("post", "http://x/login", [("user", "text"), ("pw", "password")])
    assert m._check_form(f) is None


def test_formulaire_vide_ignore():
    m = CsrfAudit()
    assert m._check_form(_form("post", "http://x/x", [])) is None


# --------------------------------------------------------------------------
# Bout-en-bout contre VulnShop
# --------------------------------------------------------------------------
def test_e2e_trouve_csrf_sur_vulnshop(engine, target):
    findings = run_module(engine, "csrf_audit", target)
    assert "csrf" in vuln_ids(findings), "aucun formulaire CSRF-able détecté"
    # le formulaire de connexion ne doit pas être signalé par ce module
    assert not any("/login" in t for t in titles(findings))
