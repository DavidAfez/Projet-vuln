"""
Tests bout-en-bout : chaque module est lancé contre la cible VulnShop et doit
retrouver les vulnérabilités qu'on y a semées. C'est la validation « ça marche
vraiment » demandée pour la soutenance.

Lancer : pytest -q         (la cible est démarrée automatiquement par conftest)
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.conftest import run_module, vuln_ids, titles


def test_port_scanner_finds_services(engine, target):
    f = run_module(engine, "port_scanner", target, start_port=2100, end_port=6400,
                   top_ports=False, udp=False)
    ids = vuln_ids(f)
    # vsFTPd 2.3.4 (CVE) + Apache 2.4.49 + Redis + protocole en clair
    assert "vulnerable_component" in ids
    assert any("2.3.4" in t or "vsftpd" in t.lower() for t in titles(f))


def test_web_recon_finds_sensitive_files(engine, target):
    f = run_module(engine, "web_recon", target)
    ids = vuln_ids(f)
    assert "sensitive_file" in ids          # .git / .env / backup
    assert "vulnerable_component" in ids     # jQuery / Apache / PHP


def test_injection_sqli(engine, target):
    f = run_module(engine, "injection_scanner", target, time_based=False)
    ids = vuln_ids(f)
    assert "sqli" in ids
    assert "sqli_auth_bypass" in ids
    # la preuve d'extraction UNION doit contenir un vrai dump
    sqli = [x for x in f if x.get("vuln_id") == "sqli" and "UNION" in x.get("evidence", "")]
    assert any("admin" in x["evidence"] for x in sqli)


def test_injection_xss_and_more(engine, target):
    f = run_module(engine, "injection_scanner", target, time_based=False)
    ids = vuln_ids(f)
    assert "xss_reflected" in ids
    assert "xss_stored" in ids
    assert "cmd_injection" in ids
    assert "ssti" in ids
    assert "path_traversal" in ids
    assert "xxe" in ids


def test_owasp_access_control_and_crypto(engine, target):
    f = run_module(engine, "owasp_scanner", target)
    ids = vuln_ids(f)
    assert "idor" in ids
    assert "privesc_cookie" in ids
    assert "jwt_none" in ids
    assert "jwt_weak_secret" in ids
    assert "no_https" in ids
    assert "business_logic" in ids
    assert "verbose_error" in ids


def test_brute_force(engine, target):
    f = run_module(engine, "brute_force", target,
                   usernames="admin,alice", max_attempts=60)
    ids = vuln_ids(f)
    assert "weak_credentials" in ids
    assert "no_rate_limit" in ids
    assert any("admin" in t and "admin123" in t for t in titles(f))


def test_full_chain_and_score(engine, target):
    """Scan complet : l'enchaînement et le score de risque fonctionnent."""
    options = {"global": {"port": 5000}, "injection_scanner": {"time_based": False}}
    mods = ["port_scanner", "web_recon", "injection_scanner", "owasp_scanner",
            "brute_force", "auth_chain"]
    data = engine.run_scan(target, mods, options)
    # enchaînement : auth_chain a réutilisé des identifiants
    assert data["context"]["credentials_found"], "aucun identifiant propagé"
    chain = next(m for m in data["results"] if m["module_name"] == "auth_chain")
    assert any(f["severity"] != "info" for f in chain["findings"])
    # score de risque élevé et couverture OWASP large
    risk = data["risk"]
    assert risk["score"] > 80
    assert risk["owasp_covered"] >= 6
    assert risk["vulnerabilities"] >= 20
