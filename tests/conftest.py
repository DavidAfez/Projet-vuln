"""
Fixtures pytest communes : on lance la cible vulnérable (VulnShop) une fois
pour toute la session de tests, sur un port dédié, puis on l'arrête.

But : les tests bout-en-bout vérifient que chaque module d'attaque trouve bien
les vulnérabilités qu'on a semées dans la cible. C'est notre garde-fou QA :
si un refactor casse un module, un test devient rouge.
"""

import os
import socket
import subprocess
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 5000


def _port_open(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


@pytest.fixture(scope="session")
def target():
    """Démarre VulnShop si elle ne tourne pas déjà, et la renvoie (host)."""
    started = None
    if not _port_open(TARGET_HOST, TARGET_PORT):
        started = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "test_target", "vulnerable_app.py")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=ROOT)
        for _ in range(40):
            if _port_open(TARGET_HOST, TARGET_PORT):
                break
            time.sleep(0.25)
        else:
            started.kill()
            pytest.skip("Impossible de démarrer la cible de test.")
    yield TARGET_HOST
    if started:
        started.terminate()
        try:
            started.wait(timeout=5)
        except subprocess.TimeoutExpired:
            started.kill()


@pytest.fixture(scope="session")
def engine():
    from core.engine import Engine
    e = Engine()
    e.discover("modules")
    return e


def run_module(engine, name, host, **opts):
    """Lance un seul module et renvoie la liste de ses findings (dicts)."""
    options = {name: opts, "global": {"port": TARGET_PORT}}
    data = engine.run_scan(host, [name], options)
    result = data["results"][0]
    assert not result["error"], f"{name} a planté : {result['error']}"
    return result["findings"]


def vuln_ids(findings):
    return {f.get("vuln_id") for f in findings if f.get("vuln_id")}


def titles(findings):
    return [f["title"] for f in findings]
