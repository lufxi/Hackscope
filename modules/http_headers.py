import re
import requests
from .base import BaseModule, fetch, UA

HEADERS = [
    ("Content-Security-Policy", "Medium", "No Content-Security-Policy",
     "CSP limits where scripts load from, reducing XSS impact.",
     "Add a restrictive Content-Security-Policy header."),
    ("X-Content-Type-Options", "Low", "Missing X-Content-Type-Options",
     "Browsers may MIME-sniff responses.", "Add 'X-Content-Type-Options: nosniff'."),
    ("Referrer-Policy", "Low", "Missing Referrer-Policy",
     "Full URLs may leak to third parties.", "Add 'Referrer-Policy: strict-origin-when-cross-origin'."),
    ("Permissions-Policy", "Low", "Missing Permissions-Policy",
     "Browser features are not restricted.", "Add a Permissions-Policy header."),
]


class HttpHeaders(BaseModule):
    name = "headers"
    label = "HTTP Security Headers"
    description = "Checks security headers, HTTPS enforcement and information leakage."

    def run(self, target):
        r = fetch(target, timeout=self.timeout)
        h = {k.lower(): v for k, v in r.headers.items()}
        out = []
        is_https = r.url.startswith("https://")

        if not is_https:
            out.append(self.finding("Site served over HTTP only", "High",
                "No HTTPS version of the site could be reached; traffic is unencrypted.",
                "Install a TLS certificate and serve the site over HTTPS.", f"Final URL: {r.url}"))
        else:
            try:
                p = requests.get(f"http://{target}/", headers=UA, timeout=self.timeout,
                                 allow_redirects=False, verify=False)
                loc = p.headers.get("Location", "")
                if not (p.is_redirect and loc.startswith("https://")):
                    out.append(self.finding("HTTP does not redirect to HTTPS", "Medium",
                        "Users visiting the plain HTTP address are not forced onto HTTPS.",
                        "Add a permanent (301) redirect from HTTP to HTTPS.",
                        f"HTTP status {p.status_code}"))
            except requests.RequestException:
                pass
            if "strict-transport-security" not in h:
                out.append(self.finding("Missing HSTS header", "Medium",
                    "Browsers are not told to always use HTTPS for this site.",
                    "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))

        for name, sev, title, desc, rec in HEADERS:
            if name.lower() not in h:
                out.append(self.finding(title, sev, desc, rec))

        csp = h.get("content-security-policy", "")
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            out.append(self.finding("Clickjacking protection missing", "Medium",
                "The page can be embedded in a frame on another site.",
                "Add 'X-Frame-Options: DENY' or CSP 'frame-ancestors'."))

        server = h.get("server", "")
        if re.search(r"\d", server):
            out.append(self.finding("Server version disclosed", "Low",
                "The Server header reveals software and version information.",
                "Hide version details in the web server configuration.", f"Server: {server}"))
        if "x-powered-by" in h:
            out.append(self.finding("Technology disclosed via X-Powered-By", "Low",
                "The header reveals the backend technology.", "Remove the X-Powered-By header.",
                f"X-Powered-By: {h['x-powered-by']}"))
        if h.get("access-control-allow-origin") == "*":
            out.append(self.finding("Permissive CORS policy", "Medium",
                "Any website may read responses from this server.",
                "Restrict Access-Control-Allow-Origin to trusted origins."))
        return out
