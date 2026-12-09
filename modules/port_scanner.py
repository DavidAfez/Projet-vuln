"""
Scanner de ports TCP + UDP codé à la main, SANS nmap.

Principe (à comprendre, c'est la base de tout scan réseau) :
  Pour savoir si un port TCP est "ouvert", on tente d'établir une connexion
  avec un socket. Le handshake TCP (SYN -> SYN/ACK -> ACK) réussit seulement
  si un service écoute derrière.
    - connexion réussie  => port OUVERT
    - connexion refusée  => port FERMÉ (le serveur répond RST)
    - timeout            => port FILTRÉ (un pare-feu avale le paquet)

  UDP n'a pas de handshake : on envoie un datagramme « sonde » adapté au
  service (requête DNS, SNMP...).
    - réponse UDP              => OUVERT
    - ICMP « port unreachable » => FERMÉ (Windows le remonte en
                                  ConnectionResetError, Linux en ECONNREFUSED)
    - rien                     => OUVERT|FILTRÉ (on ne peut pas trancher)

On accélère en scannant plusieurs ports en parallèle avec des threads,
parce qu'ouvrir un socket = surtout de l'attente (I/O), pas du calcul.

Détection de version (« fingerprinting ») : on lit la bannière que le service
envoie spontanément (SSH, FTP, SMTP) ou on lui envoie une sonde (HTTP HEAD,
Redis PING) puis on compare la version à core/vulndb.py (CVE connues).

Enchaînement : chaque service HTTP trouvé est ajouté au contexte, les modules
web suivants l'attaqueront automatiquement (plus de port codé en dur).
"""

import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.context import get_context
from core.module_base import AttackModule, Severity
from core.taxonomy import vuln, info
from core import vulndb

# Ports courants + le service qu'on s'attend à y trouver.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 2049: "NFS", 2121: "FTP-alt", 2222: "SSH-alt",
    3000: "HTTP-dev", 3306: "MySQL", 3389: "RDP", 5000: "HTTP-dev",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8000: "HTTP-alt",
    8080: "HTTP-proxy", 8443: "HTTPS-alt", 8888: "HTTP-alt", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}
EXTRA_TOP_PORTS = [p for p in COMMON_PORTS if p > 1024]

# Services qu'il vaut mieux ne PAS voir exposés.
RISKY_SERVICES = {
    23: "Telnet (tout circule en clair, y compris les mots de passe)",
    135: "MSRPC", 139: "NetBIOS", 445: "SMB (EternalBlue, ransomwares)",
    1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 3389: "RDP (BlueKeep, brute force)",
    5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached (amplification DDoS)",
    27017: "MongoDB",
}
CLEARTEXT = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 2121: "FTP"}

# Sondes UDP minimales (contenu brut construit à la main)
DNS_QUERY = (b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             b"\x07example\x03com\x00\x00\x01\x00\x01")
SNMP_GET = bytes.fromhex("302602010104067075626c6963a019020400000001020100020100300b300906052b060102010500")
NTP_REQ = b"\x1b" + b"\x00" * 47
UDP_PROBES = {53: ("DNS", DNS_QUERY), 5300: ("DNS-alt", DNS_QUERY), 5353: ("mDNS", DNS_QUERY),
              123: ("NTP", NTP_REQ), 161: ("SNMP", SNMP_GET), 1900: ("SSDP",
              b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\nMX:1\r\nST:ssdp:all\r\n\r\n"),
              69: ("TFTP", b"\x00\x01test\x00octet\x00"), 137: ("NetBIOS-NS",
              bytes.fromhex("80f00010000100000000000020434b4141414141414141414141414141414141414141414141414141414141410000210001"))}


class PortScanner(AttackModule):
    name = "port_scanner"
    description = "Scan de ports TCP/UDP + détection de version et CVE (sockets bruts, sans nmap)"
    order = 10
    category = "Réseau"
    options_schema = [
        {"name": "start_port", "label": "Port de début", "type": "number", "default": 1},
        {"name": "end_port", "label": "Port de fin", "type": "number", "default": 1024},
        {"name": "udp", "label": "Scan UDP", "type": "checkbox", "default": True},
        {"name": "timeout", "label": "Timeout (s)", "type": "number", "default": 0.5},
    ]

    def _scan_one(self, target: str, port: int, timeout: float):
        """Teste un seul port. Renvoie (port, True) si ouvert, sinon (port, False)."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            # connect_ex renvoie 0 si la connexion réussit (port ouvert),
            # un code d'erreur sinon. Plus propre que connect() qui lève une exception.
            code = sock.connect_ex((target, port))
            return port, (code == 0)

    def _grab_banner(self, target: str, port: int, timeout: float, host: str = None) -> str:
        """
        'Banner grabbing' : certains services envoient une bannière dès la
        connexion (SSH, FTP, SMTP). Sinon on envoie une sonde HTTP, puis une
        sonde Redis : la réponse trahit le protocole et souvent la version.
        """
        host_header = (host or target).encode()
        probes = [b"", b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % host_header,
                  b"PING\r\nINFO\r\n"]
        last = ""
        for probe in probes:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(max(timeout, 1.0))
                    sock.connect((target, port))
                    if probe:
                        sock.sendall(probe)
                    data = b""
                    try:
                        while len(data) < 4096:
                            chunk = sock.recv(1024)
                            if not chunk:
                                break
                            data += chunk
                            if not probe:      # bannière spontanée : une ligne suffit
                                break
                    except socket.timeout:
                        pass
                    text = data.decode(errors="ignore").strip()
                    # « -ERR » = le service n'a pas compris la sonde HTTP : on
                    # tente la suivante (ex. Redis répond à PING)
                    if text and not text.startswith("-ERR"):
                        return text
                    last = text or last
            except OSError:
                continue
        return last

    @staticmethod
    def _identify(port, banner):
        b = banner.lower()
        if b.startswith("ssh-"):
            return "SSH"
        if b.startswith("220") and "ftp" in b:
            return "FTP"
        if b.startswith("220") and ("smtp" in b or "esmtp" in b):
            return "SMTP"
        if b.startswith("http/"):
            return "HTTP"
        if "+pong" in b or "redis_version" in b:
            return "Redis"
        if "mysql" in b:
            return "MySQL"
        return COMMON_PORTS.get(port, "inconnu")

    def _udp_scan(self, target, timeout):
        results = {}
        for port, (name, payload) in UDP_PROBES.items():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout * 2)
                try:
                    s.connect((target, port))
                    s.send(payload)
                    data = s.recv(1024)
                    results[port] = ("open", name, data)
                except ConnectionResetError:
                    results[port] = ("closed", name, b"")     # ICMP port unreachable
                except ConnectionRefusedError:
                    results[port] = ("closed", name, b"")
                except socket.timeout:
                    results[port] = ("open|filtered", name, b"")
                except OSError:
                    results[port] = ("closed", name, b"")
        return results

    def run(self, target: str, options: dict) -> list:
        ctx = get_context(options, target)
        start = int(options.get("start_port", 1))
        end = int(options.get("end_port", 1024))
        timeout = float(options.get("timeout", 0.5))
        threads = int(options.get("threads", 200))
        ports = sorted(set(range(start, end + 1)) | (set(EXTRA_TOP_PORTS) if options.get("top_ports", True) else set()))
        ports = [p for p in ports if p not in ctx.excluded_ports]

        findings, open_ports = [], []
        ctx.log(f"Scan TCP de {len(ports)} ports ({threads} threads)")
        # On lance tous les scans de ports en parallèle dans un pool de threads.
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = [pool.submit(self._scan_one, target, p, timeout) for p in ports]
            for future in as_completed(futures):
                port, is_open = future.result()
                if is_open:
                    open_ports.append(port)
                    ctx.log(f"port {port}/tcp ouvert")
        open_ports.sort()
        ctx.open_ports = open_ports

        # Bannières en parallèle aussi
        with ThreadPoolExecutor(max_workers=20) as pool:
            banners = dict(zip(open_ports, pool.map(lambda p: self._grab_banner(target, p, timeout, ctx.hostname), open_ports)))

        for port in open_ports:
            banner = banners.get(port, "")
            service = self._identify(port, banner)
            first_line = banner.splitlines()[0] if banner else ""
            server_hdr = re.search(r"^server:\s*(.+)$", banner, re.I | re.M)
            version = server_hdr.group(1).strip() if server_hdr else first_line[:80]
            ctx.services[port] = {"name": service, "banner": banner[:300], "version": version}

            if service == "HTTP":
                ctx.add_web_base(f"http://{ctx.hostname}:{port}" if port != 80 else f"http://{ctx.hostname}")
            elif port in (443, 8443):
                ctx.add_web_base(f"https://{ctx.hostname}:{port}" if port != 443 else f"https://{ctx.hostname}")

            evidence = f"Bannière : {banner[:400]}" if banner else "Pas de bannière."
            if port in RISKY_SERVICES or (service == "Redis"):
                findings.append(vuln("risky_port", f"Port {port}/tcp ouvert - service sensible ({service})",
                                     description=f"{RISKY_SERVICES.get(port, service)} est joignable depuis le réseau.",
                                     evidence=evidence, url=f"{target}:{port}"))
            elif port in CLEARTEXT or service in ("FTP", "Telnet"):
                findings.append(vuln("cleartext_protocol", f"Port {port}/tcp ouvert - protocole en clair ({service})",
                                     description="Identifiants et données transitent sans chiffrement (écoute réseau, MITM).",
                                     evidence=evidence, url=f"{target}:{port}"))
            else:
                findings.append(info(f"Port {port}/tcp ouvert ({service})",
                                     f"Service identifié : {version or service}", evidence))

            # Redis sans mot de passe : on vérifie vraiment avec PING
            if service == "Redis" and "+pong" in banner.lower():
                findings.append(vuln("default_service", f"Redis sans authentification sur le port {port}",
                                     description="La commande PING répond +PONG sans mot de passe : lecture/écriture "
                                                 "de toutes les clés, voire RCE (CONFIG SET dir + module).",
                                     evidence=banner[:300], url=f"{target}:{port}"))

            # Détection de version vulnérable
            for v in vulndb.lookup(banner):
                # mémorisé pour que web_recon ne rapporte pas deux fois la même CVE
                ctx.data.setdefault("cve_seen", set()).add((v["cve"], v["product"], str(port)))
                sev = Severity(v["severity"])
                kind = "vulnerable_component" if v["cve"] != "EOL" else "outdated_component"
                label = f"vulnérable ({v['cve']})" if v["cve"] != "EOL" else "obsolète (fin de support)"
                findings.append(vuln(kind, f"{v['product']} {v['version']} {label} sur le port {port}",
                                     description=v["description"], evidence=first_line or banner[:200],
                                     severity=sev, url=f"{target}:{port}"))

        if options.get("udp", True):
            ctx.log("Scan UDP des services courants (DNS, SNMP, NTP, SSDP, TFTP)")
            for port, (state, name, data) in sorted(self._udp_scan(target, timeout).items()):
                if state == "open":
                    sev_finding = (vuln("risky_port", f"Port {port}/udp ouvert ({name})",
                                        description="Service UDP exposé : risque d'amplification DDoS / fuite d'information.",
                                        evidence=f"Réponse ({len(data)} octets) : {data[:60]!r}",
                                        url=f"{target}:{port}/udp", severity=Severity.MEDIUM)
                                   if port in (53, 123, 161, 1900, 137)
                                   else info(f"Port {port}/udp ouvert ({name})",
                                             "Le service a répondu à une sonde UDP.",
                                             f"Réponse ({len(data)} octets) : {data[:60]!r}"))
                    findings.append(sev_finding)
                    ctx.log(f"port {port}/udp ouvert ({name})")

        if not open_ports:
            findings.append(info("Aucun port TCP ouvert détecté",
                                 f"Aucun port ouvert dans la plage {start}-{end} (+ ports courants)."))
        else:
            findings.append(info(f"Synthèse : {len(open_ports)} port(s) TCP ouvert(s)",
                                 ", ".join(f"{p}/{ctx.services[p]['name']}" for p in open_ports)))
        return findings
