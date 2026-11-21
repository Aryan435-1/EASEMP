"""CVE correlation module for Risk Engine.

This module provides CVE lookup logic based on product name, version, and CPEs.
It supports two correlation sources:
- 'mock': In-memory static mock database for offline testing and sample data.
- 'nvd': Real CVE correlation using NVD API 2.0 with local SQLite caching.
"""

import logging
from typing import Any, Dict, List

from cpe_utils import (
    application_cpes,
    candidate_cpes,
    candidates_from_name,
    cpe22_to_cpe23,
    cpe_cache_key,
    has_distro_suffix,
)
from models import Finding

logger = logging.getLogger(__name__)


class NVDLookupIncomplete(Exception):
    """Raised when an NVD lookup could not be completed for a product and version."""

MOCK_CVE_DB: Dict[str, List[Dict[str, Any]]] = {
    "nginx:1.18.0": [
        {
            "cve_id": "CVE-2021-23017",
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "known_exploited": False,
        }
    ],
    "mysql:5.7.31": [
        {
            "cve_id": "CVE-2020-14812",
            "cvss_score": 4.7,
            "severity": "MEDIUM",
            "known_exploited": False,
        }
    ],
    "apache:2.4.29": [
        {
            "cve_id": "CVE-2021-41773",
            "cvss_score": 7.5,
            "severity": "HIGH",
            "known_exploited": True,
        }
    ],
    # Real CVE affecting Apache httpd 2.4.7 (used for live demo against scanme.nmap.org, an officially authorized Nmap test target)
    "apache httpd:2.4.7": [
        {
            "cve_id": "CVE-2014-0226",
            "cvss_score": 7.1,
            "severity": "HIGH",
            "known_exploited": False,
        }
    ],
}


def _correlate_nvd(
    product: str, version: str, cpes: list[str]
) -> List[Finding]:
    """Correlate vulnerabilities against NVD using candidate CPEs and local cache."""
    from nvd_cache import get_cached_cves, store_cves_in_cache
    from nvd_client import NVDError, fetch_cves_for_cpe

    # 1. Build an ordered, de-duplicated list of (candidate, from_mapping)
    candidates: list[tuple[str, bool]] = []
    seen: set[str] = set()

    for cpe in application_cpes(cpes):
        cpe23 = cpe22_to_cpe23(cpe)
        if cpe23 is None:
            continue
        for cand in candidate_cpes(cpe23):
            if cand not in seen:
                seen.add(cand)
                candidates.append((cand, False))

    if not candidates:
        for cand in candidates_from_name(product, version):
            if cand not in seen:
                seen.add(cand)
                candidates.append((cand, True))

    if not candidates:
        logger.info("no CPE candidates for %s %s", product, version)
        return []

    # 2. For each candidate in order:
    winning_cves: list[dict] | None = None
    winning_candidate: str | None = None
    winning_from_mapping: bool = False
    nvd_failed: bool = False

    for candidate, from_mapping in candidates:
        key_product, key_version = cpe_cache_key(candidate)
        cves = get_cached_cves(key_product, key_version)
        if cves is None:
            try:
                cves = fetch_cves_for_cpe(candidate)
            except NVDError as exc:
                logger.warning(
                    "NVD query failed for %s %s (candidate %r): %s",
                    product,
                    version,
                    candidate,
                    exc,
                )
                nvd_failed = True
                break

            try:
                store_cves_in_cache(key_product, key_version, cves)
            except Exception as exc:
                logger.warning(
                    "could not write NVD cache for %s:%s: %s",
                    key_product,
                    key_version,
                    exc,
                )
        if cves:
            winning_cves = cves
            winning_candidate = candidate
            winning_from_mapping = from_mapping
            break

    # 3. If a candidate won, build findings with adjusted confidence
    if winning_cves is not None:
        confidence = 0.9
        if winning_from_mapping:
            confidence = 0.75
        # Banner matching sees only the upstream version and distros such as
        # Ubuntu backport security fixes, so such matches may include
        # already-patched CVEs.
        if has_distro_suffix(version):
            confidence = min(confidence, 0.6)

        logger.info(
            "Matched candidate %r with %d CVE(s)",
            winning_candidate,
            len(winning_cves),
        )

        findings: List[Finding] = []
        for entry in winning_cves:
            finding = Finding(
                cve_id=entry["cve_id"],
                cvss_score=entry["cvss_score"],
                severity=entry["severity"],
                known_exploited=entry["known_exploited"],
                risk_score=0,
                priority="",
                confidence=confidence,
            )
            findings.append(finding)
        return findings

    # 4. If nothing won, log and return or raise
    if nvd_failed:
        raise NVDLookupIncomplete(
            f"could not check {product} {version} against NVD"
        )

    candidate_list = [c for c, _ in candidates]
    logger.info(
        "No CVEs found for any candidate spelling: %s",
        candidate_list,
    )
    return []


def correlate_cve(
    product: str,
    version: str,
    cpes: list[str] | None = None,
    source: str = "mock",
) -> List[Finding]:
    """Correlate a product and version against CVE records to identify potential vulnerabilities.

    Args:
        product: The product name (e.g., 'nginx', 'Apache').
        version: The version string (e.g., '1.18.0').
        cpes: Optional list of CPE strings detected for the service.
        source: CVE source ('mock' or 'nvd'). Defaults to 'mock'.

    Returns:
        A list of Finding objects with CVE data populated and placeholder risk parameters.

    Raises:
        ValueError: If source is not 'mock' or 'nvd'.
    """
    if source == "mock":
        key = f"{product.lower()}:{version}"
        cve_entries = MOCK_CVE_DB.get(key, [])

        findings: List[Finding] = []
        for entry in cve_entries:
            finding = Finding(
                cve_id=entry["cve_id"],
                cvss_score=entry["cvss_score"],
                severity=entry["severity"],
                known_exploited=entry["known_exploited"],
                risk_score=0,
                priority="",
                confidence=0.9,
            )
            findings.append(finding)

        return findings
    elif source == "nvd":
        return _correlate_nvd(product, version, cpes or [])
    else:
        raise ValueError(
            f"Invalid CVE source {source!r}. Must be 'mock' or 'nvd'."
        )
