import re
import socket
import ipaddress

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


class ValidationError(ValueError):
    pass


def normalize_target(raw):
    t = (raw or "").strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)
    t = t.split("/")[0].split("?")[0].split("#")[0]
    if t.count(":") == 1:          # strip :port on hostnames / IPv4
        t = t.split(":")[0]
    return t


def _blocked(ip):
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified)


def validate_target(raw, allow_private=False):
    """Validate a domain/IP, resolve it, and apply the SSRF guard."""
    t = normalize_target(raw)
    if not t or len(t) > 253:
        raise ValidationError("Enter a domain name or IP address.")
    if not re.fullmatch(r"[a-z0-9.\-:]+", t):
        raise ValidationError("Target contains invalid characters.")
    try:
        ipaddress.ip_address(t)
    except ValueError:
        if not (DOMAIN_RE.match(t) or (allow_private and t == "localhost")):
            raise ValidationError("That is not a valid domain name (example: example.com).")
    try:
        infos = socket.getaddrinfo(t, None)
    except socket.gaierror:
        raise ValidationError("The target could not be resolved. Check the spelling.")
    ips = {ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
    if not allow_private and any(_blocked(ip) for ip in ips):
        raise ValidationError("Private, loopback and reserved addresses are blocked (SSRF protection).")
    return t


def validate_password(password):
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must contain letters and numbers."
    return None
