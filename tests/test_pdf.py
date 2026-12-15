"""
Tests de l'export PDF « maison » (core/pdfwriter.py + core/report.render_pdf).

On vérifie la structure du fichier produit (en-tête, xref, trailer), le passage
multi-pages, la robustesse aux accents, et l'écriture sur disque. Si la
bibliothèque de lecture `pypdf` est présente, on valide en plus que le fichier
est réellement ouvrable (offsets xref cohérents) ; sinon ce contrôle est ignoré.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import pdfwriter, report


def _scan_data(n_findings=1):
    findings = []
    for i in range(n_findings):
        findings.append({
            "title": f"Problème n°{i} (accents é à ç € ù)",
            "severity": ["critical", "high", "medium", "low", "info"][i % 5],
            "description": "Description détaillée. " * 12,
            "evidence": f"Requête {i} -> réponse\n" + "x" * 50,
            "recommendation": "Corriger côté serveur.",
            "owasp": "A01", "owasp_name": "Broken Access Control",
            "cwe": "CWE-352", "cvss": 6.5, "stride": "T",
            "url": f"http://demo.local/page{i}", "parameter": "p",
        })
    return {
        "target": "démo.local", "ip": "127.0.0.1", "duration": 4,
        "modules_run": ["csrf_audit", "owasp_scanner"],
        "risk": {"score": 62, "grade": "C", "level": "Élevé",
                 "vulnerabilities": n_findings, "owasp_covered": 3,
                 "by_severity": {"critical": 1, "high": 1, "medium": 2},
                 "by_cia": {"C": 3, "I": 1, "A": 0},
                 "by_stride": {"Spoofing": 1, "Tampering": 2},
                 "top": [{"severity": "critical", "title": "SQLi", "module": "inj", "cvss": 9.8}]},
        "results": [{"module_name": "csrf_audit", "error": "",
                     "started_at": "t0", "finished_at": "t1", "findings": findings}],
    }


def test_structure_pdf_valide():
    data = report.render_pdf(_scan_data())
    assert data.startswith(b"%PDF-1.4")
    assert data.rstrip().endswith(b"%%EOF")
    assert b"xref" in data and b"trailer" in data
    assert b"/Type /Catalog" in data


def test_accents_ne_plantent_pas():
    # cp1252 doit encoder les accents français sans lever d'exception
    data = report.render_pdf(_scan_data(3))
    assert len(data) > 500


def test_passage_multipage():
    # On teste la pagination par sa propriété : plus de findings => strictement
    # plus de pages (sans figer un nombre de pages lié à la densité de la mise
    # en page, qui peut évoluer avec le design du rapport).
    peu = report.render_pdf(_scan_data(1))
    beaucoup = report.render_pdf(_scan_data(60))
    n_peu = peu.count(b"/Type /Page /Parent")
    n_beaucoup = beaucoup.count(b"/Type /Page /Parent")
    assert n_peu >= 1
    assert n_beaucoup > n_peu


def test_aucune_vulnerabilite():
    data = _scan_data(0)
    data["risk"]["by_severity"] = {}
    out = report.render_pdf(data)
    assert out.startswith(b"%PDF")


def test_save_pdf_ecrit_le_fichier(tmp_path):
    path = report.save_pdf(_scan_data(2), str(tmp_path))
    assert os.path.exists(path) and path.endswith(".pdf")
    with open(path, "rb") as f:
        assert f.read(5) == b"%PDF-"


def test_wrap_respecte_la_largeur():
    pdf = pdfwriter.PDF()
    max_w = 200
    lines = pdf.wrap("mot " * 100, pdf.HELV, 10, max_w)
    # chaque ligne produite tient dans la largeur mesurée (police proportionnelle)
    assert all(pdf.text_width(l, pdf.HELV, 10) <= max_w for l in lines)
    assert len(lines) > 1


def test_text_width_mesure_proportionnelle():
    pdf = pdfwriter.PDF()
    # 'i' est plus étroit que 'm' en Helvetica -> largeurs différentes
    assert pdf.text_width("i", pdf.HELV, 10) < pdf.text_width("m", pdf.HELV, 10)
    # Courier est à chasse fixe : toutes les lettres ont la même largeur
    assert pdf.text_width("i", pdf.MONO, 10) == pdf.text_width("m", pdf.MONO, 10)


def test_lecture_par_pypdf_si_disponible(tmp_path):
    try:
        import pypdf
    except ImportError:
        import pytest
        pytest.skip("pypdf non installé : validation structurelle déjà couverte")
    path = report.save_pdf(_scan_data(30), str(tmp_path))
    reader = pypdf.PdfReader(path)
    assert len(reader.pages) >= 1
