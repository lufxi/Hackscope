import ipaddress
import uuid
from concurrent.futures import ThreadPoolExecutor
import dns.resolver
from .base import BaseModule

WORDS = ["www", "mail", "ftp", "dev", "test", "staging", "stage", "admin", "api", "portal", "vpn",
         "blog", "shop", "app", "beta", "cpanel", "webmail", "ns1", "ns2", "git", "jenkins", "intranet",
         "demo", "old", "backup", "db", "sql", "cdn", "static", "support", "remote", "login", "secure"]
SENSITIVE = {"dev", "test", "staging", "stage", "admin", "vpn", "cpanel", "git", "jenkins",
             "intranet", "old", "backup", "db", "sql", "beta", "remote", "demo"}


class SubdomainFinder(BaseModule):
    name = "subdomains"
    label = "Subdomain Finder"
    description = "Wordlist-based discovery of subdomains and exposed internal-looking hosts."

    def run(self, target):
        try:
            ipaddress.ip_address(target)
            return []
        except ValueError:
            pass
        res = dns.resolver.Resolver()
        res.lifetime = res.timeout = 2.5

        def resolves(host):
            try:
                res.resolve(host, "A")
                return True
            except Exception:
                return False

        if resolves(f"{uuid.uuid4().hex[:12]}.{target}"):
            return []                      # wildcard DNS: results would be meaningless
        base = target.removeprefix("www.")
        with ThreadPoolExecutor(max_workers=16) as ex:
            hits = [w for w, ok in zip(WORDS, ex.map(lambda w: resolves(f"{w}.{base}"), WORDS)) if ok]
        out = []
        sens = [h for h in hits if h in SENSITIVE]
        if sens:
            out.append(self.finding("Internal-looking subdomains are public", "Medium",
                "Development, admin or backup hosts are resolvable and may be less protected.",
                "Restrict them to a VPN/allow-list or remove the DNS records.",
                ", ".join(f"{h}.{base}" for h in sens)))
        if hits:
            out.append(self.finding(f"{len(hits)} subdomains discovered", "Low",
                "These hosts enlarge the attack surface and each needs patching and monitoring.",
                "Maintain an inventory and remove unused records.",
                ", ".join(f"{h}.{base}" for h in hits)))
        return out
