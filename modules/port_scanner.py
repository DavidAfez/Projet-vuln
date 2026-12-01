"""
MODULE EXEMPLE — ENTIÈREMENT FONCTIONNEL.

Scanner de ports TCP codé à la main, SANS nmap.

Principe (à comprendre, c'est la base de tout scan réseau) :
  Pour savoir si un port est "ouvert", on tente d'établir une connexion TCP
  dessus avec un socket. Le handshake TCP (SYN -> SYN/ACK -> ACK) réussit
  seulement si un service écoute derrière.
    - connexion réussie  => port OUVERT
    - connexion refusée  => port FERMÉ (le serveur répond "non")
    - timeout            => port FILTRÉ (un pare-feu avale le paquet)

On accélère en scannant plusieurs ports en parallèle avec des threads,
parce qu'ouvrir un socket = surtout de l'attente (I/O), pas du calcul.

Ce fichier sert de patron : les autres modules suivent la même forme
(hériter de AttackModule, remplir name/description, implémenter run()).
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.module_base import AttackModule, Finding, Severity

# Ports courants + le service qu'on s'attend à y trouver.
# Sert à donner un sens au résultat ("port 22 = SSH") sans outil externe.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8000: "HTTP-alt", 8080: "HTTP-proxy", 27017: "MongoDB",
}

# Services qu'il vaut mieux ne PAS voir exposés : on remonte une alerte dessus.
RISKY_SERVICES = {23: "Telnet", 3389: "RDP", 5900: "VNC", 6379: "Redis", 27017: "MongoDB"}


class PortScanner(AttackModule):
    name = "port_scanner"
    description = "Scan de ports TCP (sockets bruts, sans nmap)"

    def _scan_one(self, target: str, port: int, timeout: float):
        """Teste un seul port. Renvoie (port, True) si ouvert, sinon (port, False)."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            # connect_ex renvoie 0 si la connexion réussit (port ouvert),
            # un code d'erreur sinon. Plus propre que connect() qui lève une exception.
            code = sock.connect_ex((target, port))
            return port, (code == 0)

    def _grab_banner(self, target: str, port: int, timeout: float) -> str:
        """
        'Banner grabbing' : certains services envoient une bannière à la connexion
        (version du serveur SSH, de MySQL...). On la lit pour identifier le service.
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((target, port))
                banner = sock.recv(1024)
                return banner.decode(errors="ignore").strip()
        except Exception:
            return ""

    def run(self, target: str, options: dict) -> list:
        # Options paramétrables depuis la GUI (avec des valeurs par défaut sûres)
        start = options.get("start_port", 1)
        end = options.get("end_port", 1024)
        timeout = options.get("timeout", 0.5)
        threads = options.get("threads", 100)

        findings = []
        open_ports = []

        # On lance tous les scans de ports en parallèle dans un pool de threads.
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {
                pool.submit(self._scan_one, target, port, timeout): port
                for port in range(start, end + 1)
            }
            for future in as_completed(futures):
                port, is_open = future.result()
                if is_open:
                    open_ports.append(port)

        open_ports.sort()

        # On transforme chaque port ouvert en Finding
        for port in open_ports:
            service = COMMON_PORTS.get(port, "inconnu")
            banner = self._grab_banner(target, port, timeout)

            if port in RISKY_SERVICES:
                sev = Severity.HIGH
                reco = f"Service {service} exposé : restreindre l'accès ou le désactiver."
            else:
                sev = Severity.INFO
                reco = "Vérifier que ce service doit bien être accessible publiquement."

            findings.append(Finding(
                title=f"Port {port}/tcp ouvert ({service})",
                severity=sev,
                description=f"Un service répond sur le port {port}.",
                evidence=f"Bannière : {banner}" if banner else "Pas de bannière.",
                recommendation=reco,
            ))

        if not open_ports:
            findings.append(Finding(
                title="Aucun port ouvert détecté",
                severity=Severity.INFO,
                description=f"Aucun port ouvert dans la plage {start}-{end}.",
            ))

        return findings
