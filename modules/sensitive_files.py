from .base import BaseModule, fetch

# path, severity, title, validator(text)->bool, advice
CHECKS = [
    ("/.git/HEAD", "Critical", "Git repository exposed", lambda t: t.startswith("ref:"),
     "Block access to .git and never deploy repository metadata."),
    ("/.env", "Critical", "Environment file exposed", lambda t: "=" in t and "<html" not in t.lower()[:200],
     "Remove .env from the web root and rotate every secret in it."),
    ("/phpinfo.php", "High", "phpinfo() page exposed", lambda t: "phpinfo()" in t or "PHP Version" in t,
     "Delete phpinfo files from production."),
    ("/server-status", "Medium", "Apache server-status exposed", lambda t: "Apache Server Status" in t,
     "Restrict /server-status to localhost."),
    ("/wp-config.php.bak", "Critical", "WordPress config backup exposed", lambda t: "DB_PASSWORD" in t,
     "Delete backup files and rotate database credentials."),
    ("/config.php.bak", "High", "Config backup exposed", lambda t: "<?php" in t or "=" in t,
     "Delete backup files from the web root."),
    ("/.DS_Store", "Low", ".DS_Store file exposed", lambda t: "Bud1" in t,
     "Remove .DS_Store files; they reveal directory contents."),
    ("/.htpasswd", "High", ".htpasswd exposed", lambda t: ":" in t and "<html" not in t.lower()[:200],
     "Store password files outside the web root."),
]
BINARY_PATHS = ["/backup.zip", "/backup.sql", "/db.sql", "/site.tar.gz", "/dump.sql"]


class SensitiveFiles(BaseModule):
    name = "files"
    label = "Sensitive File Exposure"
    description = "Looks for exposed repositories, configuration files, backups and info pages."

    def run(self, target):
        out = []
        for path, sev, title, check, advice in CHECKS:
            r = fetch(target, path, timeout=self.timeout)
            if r.status_code == 200 and check(r.text[:2000]):
                out.append(self.finding(title, sev, f"{path} is publicly downloadable.", advice,
                                        f"GET {path} -> HTTP 200"))
        for path in BINARY_PATHS:
            r = fetch(target, path, timeout=self.timeout, stream=True)
            ctype = r.headers.get("Content-Type", "").lower()
            r.close()
            if r.status_code == 200 and "text/html" not in ctype:
                out.append(self.finding("Backup file exposed", "High",
                    f"{path} can be downloaded by anyone.",
                    "Remove backups from the web root.", f"GET {path} -> 200, {ctype or 'unknown type'}"))
        r = fetch(target, "/robots.txt", timeout=self.timeout)
        if r.status_code == 200 and "text/html" not in r.headers.get("Content-Type", ""):
            hits = [l.split(":", 1)[1].strip() for l in r.text.splitlines()
                    if l.lower().startswith("disallow:") and l.split(":", 1)[1].strip() not in ("", "/")]
            sens = [h for h in hits if any(k in h.lower() for k in ("admin", "backup", "private", "secret", "config", "db"))]
            if sens:
                out.append(self.finding("robots.txt reveals sensitive paths", "Low",
                    "robots.txt advertises paths an attacker may target.",
                    "Protect these paths with authentication instead of hiding them.", ", ".join(sens[:8])))
        return out
