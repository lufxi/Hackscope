from .base import BaseModule, fetch


class CookieChecker(BaseModule):
    name = "cookies"
    label = "Cookie Security"
    description = "Checks cookies for Secure, HttpOnly and SameSite flags."

    def run(self, target):
        r = fetch(target, timeout=self.timeout)
        raw = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else []
        https = r.url.startswith("https://")
        no_secure, no_http, no_same = [], [], []
        for c in raw:
            name = c.split("=", 1)[0].strip()
            low = c.lower()
            if https and "secure" not in low:
                no_secure.append(name)
            if "httponly" not in low:
                no_http.append(name)
            if "samesite" not in low:
                no_same.append(name)
        out = []
        if no_secure:
            out.append(self.finding("Cookies without Secure flag", "Medium",
                "Cookies may be sent over unencrypted connections.",
                "Set the Secure attribute on all cookies.", ", ".join(no_secure)))
        if no_http:
            sess = any(k in n.lower() for n in no_http for k in ("sess", "token", "auth", "sid"))
            out.append(self.finding("Cookies without HttpOnly flag", "High" if sess else "Medium",
                "JavaScript can read these cookies, so XSS could steal them.",
                "Set the HttpOnly attribute, especially on session cookies.", ", ".join(no_http)))
        if no_same:
            out.append(self.finding("Cookies without SameSite attribute", "Low",
                "Cookies are sent on cross-site requests, which helps CSRF attacks.",
                "Set SameSite=Lax or Strict.", ", ".join(no_same)))
        return out
