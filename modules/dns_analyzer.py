import ipaddress
import dns.resolver
import dns.query
import dns.zone
from .base import BaseModule


class DNSAnalyzer(BaseModule):
    name = "dns"
    label = "DNS Analyzer"
    description = "Checks SPF, DMARC, CAA, nameserver redundancy and zone-transfer exposure."

    def _txt(self, res, name):
        try:
            return [b"".join(r.strings).decode() for r in res.resolve(name, "TXT")]
        except Exception:
            return []

    def run(self, target):
        try:
            ipaddress.ip_address(target)
            return []                      # not applicable to raw IPs
        except ValueError:
            pass
        res = dns.resolver.Resolver()
        res.lifetime = res.timeout = self.timeout
        out = []

        spf = [t for t in self._txt(res, target) if t.lower().startswith("v=spf1")]
        if not spf:
            out.append(self.finding("No SPF record", "Medium",
                "Anyone can forge email from this domain more easily.",
                "Publish an SPF TXT record listing authorised mail servers."))
        else:
            rec = spf[0].lower()
            if "+all" in rec:
                out.append(self.finding("SPF allows all senders (+all)", "High",
                    "The SPF policy permits any server to send mail.", "Use '-all' or '~all'.", spf[0]))
            elif "?all" in rec:
                out.append(self.finding("SPF policy is neutral (?all)", "Medium",
                    "The SPF policy gives no protection.", "Use '-all' or '~all'.", spf[0]))

        dmarc = [t for t in self._txt(res, "_dmarc." + target) if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            out.append(self.finding("No DMARC record", "Medium",
                "No policy exists for handling spoofed email.",
                "Publish a DMARC record at _dmarc." + target + "."))
        elif "p=none" in dmarc[0].lower().replace(" ", ""):
            out.append(self.finding("DMARC policy is monitor-only (p=none)", "Low",
                "Spoofed mail is reported but not blocked.",
                "Move to p=quarantine or p=reject.", dmarc[0]))

        try:
            res.resolve(target, "CAA")
        except Exception:
            out.append(self.finding("No CAA record", "Low",
                "Any certificate authority may issue certificates for this domain.",
                "Add a CAA record restricting issuance."))

        try:
            ns = sorted(str(r.target).rstrip(".") for r in res.resolve(target, "NS"))
        except Exception:
            ns = []
        if 0 < len(ns) < 2:
            out.append(self.finding("Only one nameserver", "Low",
                "A single nameserver is a single point of failure.", "Add a second nameserver.", str(ns)))

        for server in ns[:4]:
            try:
                ip = str(res.resolve(server, "A")[0])
                zone = dns.zone.from_xfr(dns.query.xfr(ip, target, lifetime=4))
                out.append(self.finding("DNS zone transfer allowed", "Critical",
                    f"Nameserver {server} returned the full zone ({len(zone.nodes)} records).",
                    "Restrict AXFR to authorised secondary servers only.", f"Server: {server} ({ip})"))
                break
            except Exception:
                continue
        return out
