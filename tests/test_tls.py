"""
Tests unitaires du module d'audit TLS.

Lancer depuis la racine du projet :
    python -m unittest tests.test_tls
    (ou simplement : python tests/test_tls.py)

On teste surtout la logique pure (classification des suites et des erreurs de
certificat), qui ne dépend pas du réseau et est donc reproductible. On vérifie
aussi qu'une sonde sur un port fermé conclut bien « pas de TLS » plutôt que de
planter.

C'est un premier jet qui pose le dossier tests/ : chaque module pourra ensuite
avoir le sien, ce qui nous permet de prouver à la soutenance que l'outil est
lui-même testé.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core import tlsprobe


class TestWeakCipher(unittest.TestCase):
    def test_detecte_les_suites_faibles(self):
        for name in ("ECDHE-RSA-RC4-SHA", "DES-CBC3-SHA", "NULL-MD5", "EXP-RC2-CBC-MD5"):
            self.assertTrue(tlsprobe.weak_cipher(name), f"{name} devrait être faible")

    def test_laisse_passer_les_suites_fortes(self):
        for name in ("TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256"):
            self.assertFalse(tlsprobe.weak_cipher(name), f"{name} ne devrait pas être faible")

    def test_entree_vide(self):
        self.assertFalse(tlsprobe.weak_cipher(""))
        self.assertFalse(tlsprobe.weak_cipher(None))


class TestClassifyCertError(unittest.TestCase):
    def test_expire(self):
        self.assertEqual(
            tlsprobe.classify_cert_error("certificate has expired (_ssl.c:1000)"), "expired")

    def test_auto_signe(self):
        self.assertEqual(
            tlsprobe.classify_cert_error("self-signed certificate"), "self_signed")

    def test_mauvais_hote(self):
        self.assertEqual(
            tlsprobe.classify_cert_error("Hostname mismatch, certificate is not valid"), "hostname")

    def test_autorite_inconnue(self):
        self.assertEqual(
            tlsprobe.classify_cert_error("unable to get local issuer certificate"), "untrusted")


class TestProbePortFerme(unittest.TestCase):
    def test_port_ferme_renvoie_pas_de_tls(self):
        # Le port 1 sur localhost est quasi certainement fermé : la sonde doit
        # renvoyer tls=False sans lever d'exception.
        res = tlsprobe.probe("127.0.0.1", 1, timeout=1)
        self.assertFalse(res.get("tls"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
