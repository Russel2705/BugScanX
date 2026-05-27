"""Parsers for BugScanX scan-output files and arbitrary domain/IP lists.

Scan output files produced by host_scanner / ssl scanner / etc. are
column-aligned plain text, e.g.::

    TLS       IP               SNI
    ---       --               ---
    TLSv1.3   23.45.67.89      static.whatsapp.net
    TLSv1.2   31.13.65.51      mmg.whatsapp.net

A naive ``line.strip()`` therefore won't yield a usable domain. The
``parse_scan_line`` helper below returns ``(domain, ip)`` extracted from
any single line; either component may be ``None``. It also accepts plain
domain-per-line files, so callers can handle both shapes uniformly.
"""

import re

# Practical domain matcher: letters, digits, hyphens, dots; at least one
# dot and a 2+ char TLD. We deliberately accept up-to-63-char labels but
# don't enforce IDN punycode rules - bug-host hunting frequently surfaces
# weird subdomains and we'd rather pass them through to the resolver.
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$"
)

IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$")

# Lines we should never try to parse as data
SKIP_PREFIXES = (
    "#",
    "*",
    "---",
    "===",
    "Scan Time:",
    "File Scanned:",
    "CIDR Ranges:",
)

# Column header tokens written by BugScanX scanners. If a row is composed
# entirely of these labels it's the table header and we skip it.
HEADER_TOKENS = frozenset({
    "Method", "Code", "Server", "Port", "IP", "Host", "TLS", "SNI",
    "Proxy:Port",
})


def parse_scan_line(line):
    """Extract ``(domain, ip)`` from a single line.

    Returns ``(None, None)`` for blank/comment/header/separator lines.
    Plain ``"foo.example.com"`` yields ``("foo.example.com", None)``.
    Tabular ``"TLSv1.3 23.45.67.89 static.whatsapp.net"`` yields
    ``("static.whatsapp.net", "23.45.67.89")``.
    """
    if not line:
        return None, None
    line = line.strip()
    if not line:
        return None, None
    if line.startswith(SKIP_PREFIXES):
        return None, None

    tokens = line.split()
    # Pure-header line, e.g. "Method  Code  Server  Port  IP  Host"
    if tokens and all(t in HEADER_TOKENS for t in tokens):
        return None, None

    domain = None
    ip = None
    for token in tokens:
        # Strip trailing punctuation that sometimes leaks in (commas, colons)
        token = token.strip(",;|()[]")
        if not token:
            continue
        if ip is None and IPV4_RE.match(token):
            ip = token
            continue
        if domain is None and DOMAIN_RE.match(token):
            domain = token
            continue
        if domain is not None and ip is not None:
            break
    return domain, ip


def extract_domains_and_ips(lines):
    """Run ``parse_scan_line`` over an iterable, return ``(domains, ips)``.

    Each output is a sorted list of unique values.
    """
    domains = set()
    ips = set()
    for line in lines:
        d, i = parse_scan_line(line)
        if d:
            domains.add(d)
        if i:
            ips.add(i)
    return sorted(domains), sorted(ips)
