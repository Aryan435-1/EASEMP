"""CVE correlation module for Risk Engine.

This module provides CVE lookup logic based on product name, version, and CPEs.
It supports two correlation sources:
- 'mock': In-memory static mock database for offline testing and sample data.
- 'nvd': Real CVE correlation using NVD API 2.0 with local SQLite caching.
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, List

from cpe_utils import (
    application_cpes,
    candidate_cpes,
    candidates_from_name,
    cpe22_to_cpe23,
    cpe_cache_key,
    cpe_version_is_specific,
    has_distro_suffix,
    is_specific_version,
)
from models import Finding

logger = logging.getLogger(__name__)


@dataclass
class Correlation:
    """Result of correlating a service against a vulnerability database."""

    findings: List[Finding]
    status: str  # "checked", "unmatched", or "lookup_failed"
    detail: str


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
    "apache:2.4.49": [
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


def _build_findings(
    merged_cves: dict[str, dict],
    cve_from_cpe: dict[str, bool],
    version: str,
) -> List[Finding]:
    """Convert merged NVD CVE entries into Finding objects with calibrated confidence."""
    distro_suffixed = has_distro_suffix(version)
    findings: List[Finding] = []
    for cve_id, entry in merged_cves.items():
        confidence = 0.9 if cve_from_cpe.get(cve_id) else 0.75
        # Banner matching sees only the upstream version and distros such as
        # Ubuntu backport security fixes, so such matches may include
        # already-patched CVEs.
        if distro_suffixed:
            confidence = min(confidence, 0.6)

        findings.append(
            Finding(
                cve_id=entry["cve_id"],
                cvss_score=entry["cvss_score"],
                severity=entry["severity"],
                known_exploited=entry["known_exploited"],
                risk_score=0,
                priority="",
                confidence=confidence,
            )
        )
    return findings


def _correlate_nvd(
    product: str, version: str, cpes: list[str]
) -> Correlation:
    """Correlate vulnerabilities against NVD using candidate CPEs and local cache."""
    # a. If version.strip() is non-empty and not is_specific_version(version):
    if version.strip() and not is_specific_version(version):
        return Correlation(
            findings=[],
            status="unmatched",
            detail=f"version {version!r} is a range or wildcard, not an exact version",
        )

    # b. Build candidates from BOTH CPE-derived and name-mapped sources, de-duplicated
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

    for cand in candidates_from_name(product, version):
        if cand not in seen:
            seen.add(cand)
            candidates.append((cand, True))

    # DROP every candidate whose CPE fails cpe_version_is_specific
    candidates = [
        (cand, from_map)
        for cand, from_map in candidates
        if cpe_version_is_specific(cand)
    ]

    if not candidates:
        if not product.strip() and not version.strip():
            detail = "no product name or version reported"
        elif not product.strip():
            detail = "no product name reported"
        elif not version.strip():
            detail = "no version reported"
        else:
            detail = (
                "no CPE with an exact version (Nmap reported none and the product"
                " is not in the name mapping)"
            )
        return Correlation(findings=[], status="unmatched", detail=detail)

    # c. Only after that, import nvd_cache and nvd_client lazily
    from nvd_cache import get_cached_cves, store_cves_in_cache
    from nvd_client import NVDError, fetch_cves_for_cpe

    # d. Lookup loop: query every candidate and merge results by cve_id
    merged_cves: dict[str, dict] = {}
    cve_from_cpe: dict[str, bool] = {}
    matched_cpes: list[str] = []
    nvd_failed: bool = False
    nvd_error_msg: str = ""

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
                nvd_error_msg = str(exc)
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

        logger.info("Candidate %r returned %d CVE(s)", candidate, len(cves))
        if cves:
            matched_cpes.append(candidate)
            for entry in cves:
                cve_id = entry["cve_id"]
                if cve_id not in merged_cves:
                    merged_cves[cve_id] = entry
                if not from_mapping:
                    cve_from_cpe[cve_id] = True
                elif cve_id not in cve_from_cpe:
                    cve_from_cpe[cve_id] = False

    # Outcomes:
    if nvd_failed:
        findings = _build_findings(merged_cves, cve_from_cpe, version)
        if findings:
            logger.info(
                "Merged %d unique CVE(s) before NVD failure for %s %s",
                len(findings),
                product,
                version,
            )
            detail = (
                f"partial results: {len(findings)} CVEs found before NVD failed"
                f" ({nvd_error_msg})"
            )
        else:
            detail = nvd_error_msg or f"could not check {product} {version} against NVD"
        return Correlation(
            findings=findings,
            status="lookup_failed",
            detail=detail,
        )

    if merged_cves:
        findings = _build_findings(merged_cves, cve_from_cpe, version)
        logger.info(
            "Merged %d unique CVE(s) from %d spelling(s) for %s %s",
            len(findings),
            len(matched_cpes),
            product,
            version,
        )
        return Correlation(
            findings=findings,
            status="checked",
            detail=f"{len(findings)} CVEs from {len(matched_cpes)} spelling(s): {', '.join(matched_cpes)}",
        )

    candidate_list = [c for c, _ in candidates]
    logger.info(
        "No CVEs found for any candidate spelling: %s",
        candidate_list,
    )
    return Correlation(
        findings=[],
        status="checked",
        detail="no CVEs found for any spelling",
    )


def correlate_service(
    product: str,
    version: str,
    cpes: list[str] | None = None,
    source: str = "mock",
) -> Correlation:
    """Correlate a service against CVE records and return findings with coverage status.

    Args:
        product: The product name (e.g., 'nginx', 'Apache').
        version: The version string (e.g., '1.18.0').
        cpes: Optional list of CPE strings detected for the service.
        source: CVE source ('mock' or 'nvd'). Defaults to 'mock'.

    Returns:
        Correlation containing findings list, status ('checked', 'unmatched', 'lookup_failed'),
        and explanatory detail string.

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

        return Correlation(findings=findings, status="checked", detail="mock database")
    elif source == "nvd":
        return _correlate_nvd(product, version, cpes or [])
    else:
        raise ValueError(
            f"Invalid CVE source {source!r}. Must be 'mock' or 'nvd'."
        )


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
        NVDLookupIncomplete: If source is 'nvd' and NVD lookup failed.
        ValueError: If source is not 'mock' or 'nvd'.
    """
    corr = correlate_service(product, version, cpes=cpes, source=source)
    if corr.status == "lookup_failed":
        raise NVDLookupIncomplete(corr.detail)
    return corr.findings
