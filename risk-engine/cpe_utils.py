"""CPE conversion and normalization utilities for Risk Engine.

These helpers turn Nmap's CPE 2.2 URIs into the CPE 2.3 formatted strings the
NVD API expects, and generate alternative spellings to try.
"""

import re
import urllib.parse
from typing import List, Tuple

_CPE_FIELD_RE = re.compile(r"^[A-Za-z0-9_.\-~*]+$")
_VERSION_RE = re.compile(r"^[0-9][0-9A-Za-z.]*")
_OPENSSH_PATCH_RE = re.compile(r"^(\d+(?:\.\d+)*)(p\d+)$")
_RANGE_KEYWORDS = (
    " or later",
    " or earlier",
    " or newer",
    " or older",
    " - ",
    " to ",
    " through ",
)
_WILDCARD_PATTERN = re.compile(r"\.[xX*]\b")

DISTRO_KEYWORDS: Tuple[str, ...] = (
    "ubuntu",
    "debian",
    "centos",
    "rhel",
    "red hat",
    "fedora",
    "suse",
    "alpine",
    "amzn",
    ".el",
)

# Best-effort fallback used only when Nmap supplies no application CPE,
# and is meant to be extended.
PRODUCT_CPE_MAP: dict[str, list[tuple[str, str]]] = {
    "apache httpd": [("apache", "http_server")],
    "openssh": [("openbsd", "openssh")],
    "nginx": [("f5", "nginx"), ("nginx", "nginx")],
    "mysql": [("oracle", "mysql"), ("mysql", "mysql")],
    "mariadb": [("mariadb", "mariadb")],
    "postgresql db": [("postgresql", "postgresql")],
    "openssl": [("openssl", "openssl")],
    "proftpd": [("proftpd", "proftpd")],
    "vsftpd": [("vsftpd_project", "vsftpd"), ("beasts", "vsftpd")],
    "lighttpd": [("lighttpd", "lighttpd")],
    "samba smbd": [("samba", "samba")],
    "exim smtpd": [("exim", "exim")],
    "postfix smtpd": [("postfix", "postfix")],
    "isc bind": [("isc", "bind")],
    "redis key-value store": [("redis", "redis")],
    "mongodb": [("mongodb", "mongodb")],
    "microsoft iis httpd": [("microsoft", "internet_information_services")],
}


def cpe22_to_cpe23(cpe: str) -> str | None:
    """Convert a CPE 2.2 URI into a standard CPE 2.3 formatted string.

    If the input already starts with 'cpe:2.3:', it is returned unchanged.
    The input must start with 'cpe:/', otherwise None is returned.
    """
    if not isinstance(cpe, str):
        return None
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return None

    remainder = cpe[5:]
    raw_fields = remainder.split(":")
    if len(raw_fields) > 7:
        return None

    while len(raw_fields) < 7:
        raw_fields.append("*")

    fields: List[str] = []
    for raw in raw_fields:
        decoded = urllib.parse.unquote(raw)
        if not decoded:
            decoded = "*"
        if not _CPE_FIELD_RE.match(decoded):
            return None
        fields.append(decoded)

    part, vendor, product, version, update, edition, language = fields
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:{edition}:{language}:*:*:*:*"


def application_cpes(cpes: list[str]) -> list[str]:
    """Keep only application CPEs ('cpe:/a:' or 'cpe:2.3:a:'), preserving order."""
    return [
        cpe
        for cpe in cpes
        if isinstance(cpe, str)
        and (cpe.startswith("cpe:/a:") or cpe.startswith("cpe:2.3:a:"))
    ]


def clean_version(version: str) -> str:
    """Return the leading match of r'^[0-9][0-9A-Za-z.]*' in version.strip(), or '' if none."""
    if not isinstance(version, str):
        return ""
    match = _VERSION_RE.match(version.strip())
    return match.group(0) if match else ""


def has_distro_suffix(version: str) -> bool:
    """Check if the text after clean_version contains a known Linux distro keyword."""
    if not isinstance(version, str):
        return False
    stripped = version.strip()
    match = _VERSION_RE.match(stripped)
    after = stripped[match.end():] if match else stripped
    after_lower = after.lower()
    return any(keyword in after_lower for keyword in DISTRO_KEYWORDS)


def candidate_cpes(cpe23: str) -> list[str]:
    """Generate ordered, de-duplicated candidate CPE 2.3 spellings to try."""
    base_list: list[str] = [cpe23]
    parts = cpe23.split(":")
    if len(parts) == 13:
        version = parts[5]
        if version not in ("", "*", "-"):
            cleaned = clean_version(version)
            if cleaned and cleaned != version:
                cleaned_parts = list(parts)
                cleaned_parts[5] = cleaned
                base_list.append(":".join(cleaned_parts))

    results: list[str] = []
    seen: set[str] = set()

    def _add(item: str) -> None:
        if item not in seen:
            seen.add(item)
            results.append(item)

    for cand in base_list:
        _add(cand)
        cparts = cand.split(":")
        if len(cparts) == 13 and cparts[6] == "*":
            match = _OPENSSH_PATCH_RE.match(cparts[5])
            if match:
                alt_parts = list(cparts)
                alt_parts[5] = match.group(1)
                alt_parts[6] = match.group(2)
                _add(":".join(alt_parts))

    return results


def candidates_from_name(product: str, version: str) -> list[str]:
    """Build candidate CPE 2.3 strings from a product name and version string."""
    if not isinstance(product, str) or not isinstance(version, str):
        return []
    product_key = product.strip().lower()
    pairs = PRODUCT_CPE_MAP.get(product_key)
    ver = clean_version(version)
    if not pairs or not ver:
        return []

    results: list[str] = []
    seen: set[str] = set()
    for vendor, prod in pairs:
        base_cpe = f"cpe:2.3:a:{vendor}:{prod}:{ver}:*:*:*:*:*:*:*"
        for cand in candidate_cpes(base_cpe):
            if cand not in seen:
                seen.add(cand)
                results.append(cand)
    return results


def cpe_cache_key(cpe23: str) -> tuple[str, str]:
    """Derive a cache key tuple from a CPE 2.3 string."""
    if not isinstance(cpe23, str):
        return ("", "")
    parts = cpe23.split(":")
    if len(parts) == 13 and parts[0] == "cpe" and parts[1] == "2.3":
        vendor = parts[3]
        product = parts[4]
        version = parts[5]
        update = parts[6]
        prod_key = f"{vendor}:{product}"
        if update in ("*", "-", ""):
            return (prod_key, version)
        return (prod_key, f"{version}:{update}")
    return (cpe23, "")


def is_specific_version(version: str) -> bool:
    """Return False if version is empty, wildcard, range, or unspecific."""
    if not isinstance(version, str):
        return False
    stripped = version.strip()
    if stripped in ("", "*", "-"):
        return False
    if not clean_version(stripped):
        return False
    low = stripped.lower()
    if any(kw in low for kw in _RANGE_KEYWORDS):
        return False
    if _WILDCARD_PATTERN.search(stripped):
        return False
    return True


def cpe_version_is_specific(cpe23: str) -> bool:
    """Return True only if cpe23 has 13 fields and version (index 5) is not '*', '-', or empty."""
    if not isinstance(cpe23, str):
        return False
    parts = cpe23.split(":")
    if len(parts) != 13:
        return False
    v = parts[5].strip()
    return v not in ("*", "-", "")
