from dataclasses import dataclass
from urllib.parse import urljoin, urlparse
import requests

requests.packages.urllib3.disable_warnings()
UA = {"User-Agent": "HackScope/1.0 (educational, non-intrusive security assessment)"}


@dataclass
class Finding:
    module: str
    title: str
    severity: str          # Critical | High | Medium | Low
    description: str
    recommendation: str
    evidence: str = ""


class BaseModule:
    name = "base"
    label = "Base"
    description = ""

    def __init__(self, timeout=6):
        self.timeout = timeout

    def run(self, target):
        raise NotImplementedError

    def safe_run(self, target):
        """Run the module; one failing module never aborts the scan."""
        try:
            return self.run(target), None
        except Exception as exc:  # noqa
            return [], f"{self.label}: {type(exc).__name__}: {str(exc)[:150]}"

    def finding(self, title, severity, description, recommendation, evidence=""):
        return Finding(self.name, title, severity, description, recommendation, evidence)


def _same_site(url, target):
    host = (urlparse(url).hostname or "").lower().removeprefix("www.")
    return host == target.removeprefix("www.")


def fetch(target, path="/", timeout=6, schemes=("https", "http"), **kw):
    """GET with HTTPS->HTTP fallback. Redirects are followed only within the same host (SSRF safety)."""
    last = None
    for scheme in schemes:
        url = f"{scheme}://{target}{path}"
        try:
            for _ in range(4):
                r = requests.get(url, headers=UA, timeout=timeout, allow_redirects=False, verify=False, **kw)
                loc = r.headers.get("Location")
                if r.is_redirect and loc:
                    nxt = urljoin(url, loc)
                    if _same_site(nxt, target):
                        r.close()
                        url = nxt
                        continue
                break
            return r
        except requests.RequestException as exc:
            last = exc
    raise ConnectionError(f"Could not connect to {target} over HTTPS or HTTP ({type(last).__name__})")
