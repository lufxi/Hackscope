from .port_scanner import PortScanner
from .http_headers import HttpHeaders
from .ssl_checker import SSLChecker
from .dns_analyzer import DNSAnalyzer
from .sensitive_files import SensitiveFiles
from .cookie_checker import CookieChecker
from .subdomain_finder import SubdomainFinder

MODULES = {m.name: m for m in (HttpHeaders, SSLChecker, PortScanner, DNSAnalyzer,
                                SensitiveFiles, CookieChecker, SubdomainFinder)}
