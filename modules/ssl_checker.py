import socket
import ssl
import time
from .base import BaseModule


class SSLChecker(BaseModule):
    name = "ssl"
    label = "SSL/TLS Checker"
    description = "Checks certificate validity, expiry, hostname match and legacy protocols."

    def run(self, target):
        out = []
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((target, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=target) as s:
                    cert, version = s.getpeercert(), s.version()
            days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
            if days < 0:
                out.append(self.finding("SSL certificate expired", "High",
                    f"The certificate expired {abs(days)} days ago.", "Renew the certificate immediately.",
                    f"notAfter: {cert['notAfter']}"))
            elif days < 15:
                out.append(self.finding("SSL certificate expires very soon", "Medium",
                    f"The certificate expires in {days} days.", "Renew now and automate renewal.",
                    f"notAfter: {cert['notAfter']}"))
            elif days < 30:
                out.append(self.finding("SSL certificate expires within 30 days", "Low",
                    f"The certificate expires in {days} days.", "Schedule renewal.",
                    f"notAfter: {cert['notAfter']}"))
            if version in ("TLSv1", "TLSv1.1"):
                out.append(self.finding("Deprecated TLS version negotiated", "High",
                    f"Connection used {version}.", "Allow only TLS 1.2 and 1.3."))
        except ssl.SSLCertVerificationError as e:
            msg = (e.verify_message or str(e)).lower()
            if "hostname" in msg or "doesn't match" in msg or "match" in msg:
                out.append(self.finding("Certificate hostname mismatch", "High",
                    "The certificate was not issued for this hostname.",
                    "Install a certificate that covers this domain.", e.verify_message or str(e)))
            elif "expired" in msg:
                out.append(self.finding("SSL certificate expired", "High",
                    "The certificate has expired.", "Renew the certificate immediately.", e.verify_message))
            else:
                out.append(self.finding("Untrusted or self-signed certificate", "High",
                    "Browsers will not trust this certificate.",
                    "Use a certificate from a trusted CA (e.g. Let's Encrypt).", e.verify_message or str(e)))
        except (ConnectionRefusedError, socket.timeout, TimeoutError, OSError) as e:
            if isinstance(e, ssl.SSLError):
                raise
            return [self.finding("No HTTPS service on port 443", "Medium",
                "Port 443 did not accept a TLS connection.",
                "Enable HTTPS with a valid certificate.", str(e)[:120])]

        # legacy protocol probe (TLS 1.0 / 1.1)
        try:
            legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            legacy.check_hostname = False
            legacy.verify_mode = ssl.CERT_NONE
            legacy.minimum_version = ssl.TLSVersion.TLSv1
            legacy.maximum_version = ssl.TLSVersion.TLSv1_1
            legacy.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((target, 443), timeout=self.timeout) as sock:
                with legacy.wrap_socket(sock, server_hostname=target) as s:
                    out.append(self.finding("Server supports TLS 1.0/1.1", "High",
                        "Legacy protocols with known weaknesses are still enabled.",
                        "Disable TLS 1.0 and 1.1.", f"Negotiated: {s.version()}"))
        except Exception:
            pass
        return out
