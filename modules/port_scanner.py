import socket
from concurrent.futures import ThreadPoolExecutor
from .base import BaseModule

# port: (service, severity, advice)
RISKY = {
    21: ("FTP", "High", "FTP sends credentials in clear text. Use SFTP/FTPS or close the port."),
    22: ("SSH", "Low", "SSH is exposed. Use key-based login, disable root login and restrict by IP."),
    23: ("Telnet", "Critical", "Telnet is unencrypted and obsolete. Disable it and use SSH."),
    25: ("SMTP", "Low", "Mail server exposed. Ensure it is not an open relay and requires TLS."),
    110: ("POP3", "Medium", "POP3 is often unencrypted. Use POP3S or IMAPS."),
    135: ("MS-RPC", "High", "Windows RPC should never be exposed to the internet. Firewall it."),
    139: ("NetBIOS", "High", "NetBIOS leaks host information. Block at the firewall."),
    143: ("IMAP", "Medium", "IMAP is often unencrypted. Enforce IMAPS."),
    445: ("SMB", "High", "SMB exposure has led to major worm outbreaks. Block it externally."),
    1433: ("MS SQL Server", "High", "Databases must not be reachable from the internet."),
    3306: ("MySQL", "High", "Databases must not be reachable from the internet. Bind to localhost/VPN."),
    3389: ("RDP", "High", "RDP is a common ransomware entry point. Use VPN and MFA."),
    5432: ("PostgreSQL", "High", "Databases must not be reachable from the internet."),
    5900: ("VNC", "High", "VNC is weakly protected. Tunnel via VPN/SSH."),
    6379: ("Redis", "Critical", "Redis is frequently unauthenticated. Bind to localhost and require auth."),
    8080: ("HTTP-alt", "Low", "Alternate web port open. Confirm it is intended and secured."),
    9200: ("Elasticsearch", "High", "Elasticsearch often lacks authentication. Restrict network access."),
    27017: ("MongoDB", "Critical", "MongoDB is frequently exposed without auth. Restrict network access."),
}


class PortScanner(BaseModule):
    name = "ports"
    label = "Port Scanner"
    description = "Checks common TCP ports and flags risky exposed services."

    def _probe(self, host, port):
        try:
            with socket.create_connection((host, port), timeout=1.2) as s:
                banner = ""
                try:
                    s.settimeout(0.8)
                    banner = s.recv(120).decode("utf-8", "ignore").strip().splitlines()[0][:100]
                except Exception:
                    pass
                return port, True, banner
        except OSError:
            return port, False, ""

    def run(self, target):
        host = socket.gethostbyname(target)
        ports = sorted(set(RISKY) | {80, 443})
        with ThreadPoolExecutor(max_workers=30) as ex:
            results = list(ex.map(lambda p: self._probe(host, p), ports))
        findings, open_ports = [], []
        for port, is_open, banner in results:
            if not is_open:
                continue
            open_ports.append(port)
            if port in RISKY:
                svc, sev, advice = RISKY[port]
                findings.append(self.finding(
                    f"Open port {port} ({svc})", sev,
                    f"{svc} is reachable on {host}:{port}.", advice,
                    f"Banner: {banner}" if banner else f"Port {port} accepted a TCP connection"))
        if open_ports and not findings:
            findings.append(self.finding(
                "Only web ports exposed", "Low",
                "Only standard web ports are reachable, which is a good baseline.",
                "Keep unused services closed and review periodically.", f"Open: {open_ports}"))
        return findings
