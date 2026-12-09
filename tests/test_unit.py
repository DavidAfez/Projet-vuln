"""
Tests unitaires : briques du socle (core/) sans réseau.
Rapides, ils tournent même sans la cible lancée.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import risk, vulndb
from core.taxonomy import vuln, TAXONOMY, OWASP_2025
from core.context import parse_page


# ---- taxonomie ----
def test_taxonomy_entries_wellformed():
    for vid, row in TAXONOMY.items():
        assert len(row) == 8, f"{vid} mal formée"
        sev, owasp, cwe, stride, cia, cvss, dread, reco = row
        assert owasp in OWASP_2025
        assert 0 <= cvss <= 10
        assert len(dread) == 5


def test_vuln_builder_fills_metadata():
    f = vuln("sqli", title="test", evidence="x")
    d = f.to_dict()
    assert d["severity"] == "critical"
    assert d["owasp"] == "A05"
    assert d["cwe"] == "CWE-89"
    assert d["cvss"] > 8


# ---- score de risque ----
def _scan(*sev_cvss):
    findings = []
    for sev, cvss in sev_cvss:
        findings.append({"severity": sev, "cvss": cvss, "owasp": "A05",
                         "stride": "T", "cia": "C"})
    return {"results": [{"module_name": "m", "findings": findings}]}


def test_risk_zero_when_no_vuln():
    assert risk.compute(_scan())["score"] == 0.0


def test_risk_increases_with_severity():
    low = risk.compute(_scan(("low", 3)))["score"]
    crit = risk.compute(_scan(("critical", 9.8)))["score"]
    assert crit > low > 0


def test_risk_bounded_and_diminishing():
    many = risk.compute(_scan(*[("medium", 5)] * 50))["score"]
    assert many <= 100
    one_crit = risk.compute(_scan(("critical", 9.8)))["score"]
    # une critique pèse plus que deux moyennes
    two_med = risk.compute(_scan(("medium", 5), ("medium", 5)))["score"]
    assert one_crit > two_med


def test_risk_grade_letters():
    assert risk.compute(_scan())["grade"] == "A"
    assert risk.compute(_scan(*[("critical", 9.8)] * 5))["grade"] in ("D", "E")


# ---- base de CVE ----
def test_vulndb_detects_known():
    assert any(v["cve"] == "CVE-2011-2523" for v in vulndb.lookup("220 (vsFTPd 2.3.4)"))
    assert any("2021-41773" in v["cve"] for v in vulndb.lookup("Server: Apache/2.4.49"))


def test_vulndb_ignores_patched():
    # Apache 2.4.59 ne doit pas matcher les CVE des vieilles versions
    assert not any(v["cve"] == "CVE-2021-41773" for v in vulndb.lookup("Apache/2.4.59"))


def test_version_compare():
    assert vulndb._cmp("2.4.49", "2.4.50") < 0
    assert vulndb._cmp("1.0.1g", "1.0.1f") > 0
    assert vulndb._cmp("7.7", "7.7") == 0


# ---- parsing HTML ----
def test_parse_forms_and_links():
    html = """<a href="/x">x</a><form action="/login" method="post">
      <input name="user"><input name="pass" type="password">
      <input type="hidden" name="csrf" value="abc"></form>"""
    p = parse_page(html)
    assert "/x" in p.links
    assert p.forms[0]["action"] == "/login"
    assert {i["name"] for i in p.forms[0]["inputs"]} == {"user", "pass", "csrf"}


def _vscan(*items):
    """items = (vuln_id, cvss, severity)"""
    return {"results": [{"module_name": "m", "findings": [
        {"vuln_id": v, "cvss": c, "severity": s, "owasp": "A02", "stride": "I", "cia": "C",
         "title": v} for v, c, s in items]}]}


def test_risk_duplicates_count_once():
    one = risk.compute(_vscan(("missing_header", 3.1, "low")))["score"]
    many = risk.compute(_vscan(*[("missing_header", 3.1, "low")] * 20))["score"]
    assert one == many


def test_risk_one_sqli_outweighs_many_config_issues():
    config = risk.compute(_vscan(("missing_header", 3.1, "low"), ("missing_csp", 4.3, "medium"),
                                 ("info_disclosure", 3.7, "low"), ("trace_enabled", 3.7, "low"),
                                 ("insecure_cookie", 5.4, "medium")))["score"]
    sqli = risk.compute(_vscan(("sqli", 9.8, "critical")))["score"]
    assert sqli > config


# ---- brute force : pas de faux positif de connexion ----
class _FakeResp:
    def __init__(self, status=200, location="", set_cookie=None, body=""):
        self.status = status
        self._loc = location
        self._sc = set_cookie or []
        self.raw = body.encode()
    @property
    def text(self): return self.raw.decode()
    def header(self, name, default=""):
        return self._loc if name.lower() == "location" else default
    def header_all(self, name):
        return self._sc if name.lower() == "set-cookie" else []


def test_bruteforce_no_falsepositive_when_session_always_set():
    from modules.brute_force import BruteForce
    bf = BruteForce()
    # l'app pose un cookie de session ET renvoie "Login failed" sur CHAQUE essai
    fail = _FakeResp(200, set_cookie=["session=abc; Path=/"], body="Login failed: invalid")
    attempt = _FakeResp(200, set_cookie=["session=def; Path=/"], body="Login failed: invalid")
    assert bf._is_success(attempt, fail) is False


def test_bruteforce_detects_real_login_redirect():
    from modules.brute_force import BruteForce
    bf = BruteForce()
    fail = _FakeResp(302, location="/login?error=1")
    good = _FakeResp(302, location="/dashboard", set_cookie=["session=xyz"])
    assert bf._is_success(good, fail) is True
