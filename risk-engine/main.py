"""Main pipeline orchestration for Risk Engine.

This module orchestrates the full Risk Engine pipeline:
1. Ingests recon input (matching recon_output.schema.json).
2. Performs CVE correlation (correlate_cve) and rule-based misconfiguration checks (check_misconfigurations).
3. Applies contextual risk scoring (score_finding) based on asset criticality and exposure.
4. Produces structured output (matching findings_output.schema.json).
"""

import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List

from cve_correlation import correlate_cve, correlate_service
from misconfig_checks import check_misconfigurations
from models import AssetFindings, Finding, Service
from risk_scoring import score_finding

logger = logging.getLogger(__name__)

# Asset business criticality ratings (0-10)
ASSET_CRITICALITY: Dict[str, int] = {
    "api.lab.local": 8,
    "db01.lab.local": 9,
    "vpn01.lab.local": 7,
}
DEFAULT_CRITICALITY: int = 5


def process_recon_output(
    recon_data: List[Dict[str, Any]],
    cve_source: str = "mock",
    coverage: list[dict] | None = None,
) -> List[AssetFindings]:
    """Process recon data through CVE correlation, misconfiguration checks, and risk scoring.

    Args:
        recon_data: List of asset dictionaries matching recon_output.schema.json structure.
        cve_source: Data source for CVE correlation ('mock' or 'nvd'). Defaults to 'mock'.
        coverage: Optional list to collect coverage information for every service.

    Returns:
        List of AssetFindings objects containing scored findings for each service with findings.
    """
    results: List[AssetFindings] = []

    for asset_item in recon_data:
        asset_info = asset_item.get("asset", {})
        hostname = asset_info.get("hostname", "")
        exposure = asset_info.get("exposure", "internal")
        raw_crit = asset_info.get("criticality")
        if isinstance(raw_crit, int) and not isinstance(raw_crit, bool):
            asset_criticality = max(0, min(raw_crit, 10))
        else:
            asset_criticality = ASSET_CRITICALITY.get(hostname, DEFAULT_CRITICALITY)

        services = asset_item.get("services", [])
        for svc_dict in services:
            service = Service(
                port=svc_dict["port"],
                protocol=svc_dict["protocol"],
                service_name=svc_dict["service_name"],
                product=svc_dict.get("product", ""),
                version=svc_dict.get("version", ""),
                banner=svc_dict.get("banner", ""),
                cpes=svc_dict.get("cpes", []),
            )

            # Correlate service with CVE source and check coverage status
            correlation = correlate_service(
                service.product,
                service.version,
                cpes=service.cpes,
                source=cve_source,
            )
            cve_findings = correlation.findings

            if coverage is not None:
                coverage.append({
                    "asset": hostname,
                    "port": service.port,
                    "product": service.product,
                    "version": service.version,
                    "status": correlation.status,
                    "note": correlation.detail,
                })

            misconfig_findings = check_misconfigurations(service, exposure)
            combined_findings: List[Finding] = cve_findings + misconfig_findings

            # Apply risk scoring to all findings
            for finding in combined_findings:
                score_finding(finding, exposure, asset_criticality)

            # Only record services that yielded findings
            if combined_findings:
                asset_finding = AssetFindings(
                    asset=hostname,
                    port=service.port,
                    product=service.product,
                    version=service.version,
                    findings=combined_findings,
                    status=correlation.status,
                    note=correlation.detail,
                )
                results.append(asset_finding)

    return results


def findings_to_dict(asset_findings: AssetFindings) -> Dict[str, Any]:
    """Convert an AssetFindings object into a JSON-serializable dictionary matching findings_output.schema.json.

    Args:
        asset_findings: AssetFindings dataclass instance.

    Returns:
        Plain dictionary matching findings_output.schema.json structure.
    """
    data: Dict[str, Any] = {
        "asset": asset_findings.asset,
        "port": asset_findings.port,
        "product": asset_findings.product,
        "version": asset_findings.version,
        "status": asset_findings.status,
        "findings": [
            {
                "cve_id": finding.cve_id,
                "cvss_score": finding.cvss_score,
                "severity": finding.severity,
                "known_exploited": finding.known_exploited,
                "risk_score": finding.risk_score,
                "priority": finding.priority,
                "confidence": finding.confidence,
            }
            for finding in asset_findings.findings
        ],
    }
    if asset_findings.note:
        data["note"] = asset_findings.note
    return data


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    repo_root = Path(__file__).resolve().parent.parent
    datasets = {
        "sample": {
            "input": repo_root / "shared" / "sample_data" / "sample_recon_output.json",
            "output": repo_root / "risk-engine" / "findings_output_sample.json",
            "cve_source": "mock",
        },
        "live": {
            "input": repo_root / "shared" / "sample_data" / "live_recon_output.json",
            "output": repo_root / "risk-engine" / "findings_output_live.json",
            "cve_source": "nvd",
        },
        "lab": {
            "input": repo_root / "private" / "lab_recon_output.json",
            "output": repo_root / "private" / "lab_findings_output.json",
            "cve_source": "nvd",
        },
        "home": {
            "input": repo_root / "private" / "home_recon_output.json",
            "output": repo_root / "private" / "home_findings_output.json",
            "cve_source": "nvd",
        },
    }

    dataset_name = sys.argv[1] if len(sys.argv) > 1 else "sample"
    if dataset_name not in datasets:
        valid_names = ", ".join(repr(k) for k in datasets.keys())
        print(f"Unknown dataset {dataset_name!r}. Valid datasets are: {valid_names}")
        sys.exit(2)

    cfg = datasets[dataset_name]
    input_path = cfg["input"]
    output_path = cfg["output"]
    cve_source = cfg["cve_source"]

    if not input_path.exists():
        print(f"Error: Recon input file does not exist: {input_path}")
        sys.exit(1)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(input_path, "r", encoding="utf-8") as f:
        recon_data = json.load(f)

    coverage: list[dict] = []
    asset_findings_list = process_recon_output(
        recon_data, cve_source=cve_source, coverage=coverage
    )

    findings_by_asset_port: Dict[tuple[str, int], AssetFindings] = {
        (af.asset, af.port): af for af in asset_findings_list
    }

    final_findings_list: List[AssetFindings] = []
    for entry in coverage:
        key = (entry["asset"], entry["port"])
        if key in findings_by_asset_port:
            af = findings_by_asset_port[key]
            af.status = entry["status"]
            af.note = entry["note"]
        else:
            af = AssetFindings(
                asset=entry["asset"],
                port=entry["port"],
                product=entry["product"],
                version=entry["version"],
                findings=[],
                status=entry["status"],
                note=entry["note"],
            )
        final_findings_list.append(af)

    dict_results = [findings_to_dict(af) for af in final_findings_list]

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(dict_results, f, indent=2)

    total_assets = len(recon_data)
    total_services = len(coverage)
    checked_count = sum(1 for c in coverage if c["status"] == "checked")
    unmatched_count = sum(1 for c in coverage if c["status"] == "unmatched")
    failed_count = sum(1 for c in coverage if c["status"] == "lookup_failed")
    total_findings = sum(len(af.findings) for af in asset_findings_list)

    print(
        f"Processed {total_assets} assets, {total_services} services: "
        f"{checked_count} checked, {unmatched_count} unmatched, {failed_count} lookup failed; "
        f"{total_findings} findings (source: {cve_source})"
    )
    for c in coverage:
        if c["status"] != "checked":
            print(f"  - {c['asset']}:{c['port']} {c['product']} {c['version']}: {c['note']}")
