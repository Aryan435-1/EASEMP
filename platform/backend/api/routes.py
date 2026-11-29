"""API routes for datasets, assets, services, findings, summary statistics, and security report."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

try:
    from ..db.database import get_db
    from ..db.models import Asset, Finding, Service
except (ImportError, ValueError):
    from db.database import get_db
    from db.models import Asset, Finding, Service


router = APIRouter()

DATASET_METADATA: List[Dict[str, str]] = [
    {
        "name": "sample",
        "label": "Sample data",
        "description": "Simulated lab data",
    },
    {
        "name": "live",
        "label": "Live scan",
        "description": "Real scan of scanme.nmap.org",
    },
    {
        "name": "lab",
        "label": "Lab VM",
        "description": "Scan of a deliberately vulnerable lab VM (Metasploitable 2)",
    },
    {
        "name": "home",
        "label": "Home network",
        "description": "Scan of your own network",
    },
]

DATASET_LABELS: Dict[str, str] = {
    m["name"]: m["label"] for m in DATASET_METADATA
}


@router.get("/api/datasets", response_model=List[Dict[str, Any]])
def get_datasets(
    db: Session = Depends(get_db),
    dataset: str = Query(default="sample", description="Dataset query parameter"),
) -> List[Dict[str, Any]]:
    """Retrieve metadata and availability status for supported datasets.

    Args:
        db (Session): SQLAlchemy database session.
        dataset (str): Dataset query parameter (defaults to 'sample').

    Returns:
        List[Dict[str, Any]]: Metadata list for 'sample', 'live', and 'home' datasets in order.
    """
    results: List[Dict[str, Any]] = []
    for meta in DATASET_METADATA:
        ds_name = meta["name"]
        assets_count = db.query(Asset).filter(Asset.dataset == ds_name).count()
        services_count = (
            db.query(Service)
            .join(Asset, Service.asset_id == Asset.id)
            .filter(Asset.dataset == ds_name)
            .count()
        )
        findings_count = (
            db.query(Finding)
            .join(Asset, Finding.asset_id == Asset.id)
            .filter(Asset.dataset == ds_name)
            .count()
        )
        results.append(
            {
                "name": ds_name,
                "label": meta["label"],
                "description": meta["description"],
                "assets": assets_count,
                "services": services_count,
                "findings": findings_count,
                "available": assets_count > 0,
            }
        )

    return results


@router.get("/api/assets", response_model=List[Dict[str, Any]])
def get_assets(
    db: Session = Depends(get_db),
    dataset: str = Query(default="sample", description="Dataset to query: 'sample', 'live', or 'home'"),
) -> List[Dict[str, Any]]:
    """Retrieve target assets for the given dataset with service counts and risk metrics.

    Args:
        db (Session): SQLAlchemy database session.
        dataset (str): Dataset label to filter by ('sample', 'live', or 'home'). Defaults to 'sample'.

    Returns:
        List[Dict[str, Any]]: List of asset dictionaries with finding and service statistics.
    """
    assets = db.query(Asset).filter(Asset.dataset == dataset).all()
    results: List[Dict[str, Any]] = []
    for asset in assets:
        findings = asset.findings
        if findings:
            best_finding = max(findings, key=lambda f: f.risk_score or 0)
            max_risk = best_finding.risk_score or 0
            top_priority = best_finding.priority
        else:
            max_risk = 0
            top_priority = None

        services = asset.services
        service_count = len(services)
        not_assessed_count = sum(1 for s in services if s.status != "checked")

        results.append(
            {
                "id": asset.id,
                "hostname": asset.hostname,
                "ip": asset.ip,
                "exposure": asset.exposure,
                "criticality": asset.criticality,
                "vendor": asset.vendor,
                "role": asset.role,
                "finding_count": len(findings),
                "service_count": service_count,
                "max_risk": max_risk,
                "top_priority": top_priority,
                "not_assessed_count": not_assessed_count,
            }
        )
    return results


@router.get("/api/services", response_model=List[Dict[str, Any]])
def get_services(
    db: Session = Depends(get_db),
    dataset: str = Query(default="sample", description="Dataset to query: 'sample', 'live', or 'home'"),
) -> List[Dict[str, Any]]:
    """Retrieve services for the given dataset with aggregated finding metrics.

    Args:
        db (Session): SQLAlchemy database session.
        dataset (str): Dataset label to filter by ('sample', 'live', or 'home'). Defaults to 'sample'.

    Returns:
        List[Dict[str, Any]]: List of service dictionaries sorted by asset hostname and port.
    """
    services = (
        db.query(Service)
        .join(Asset, Service.asset_id == Asset.id)
        .filter(Asset.dataset == dataset)
        .order_by(Asset.hostname.asc(), Service.port.asc())
        .all()
    )

    findings = (
        db.query(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(Asset.dataset == dataset)
        .all()
    )

    findings_by_asset_port: Dict[tuple[int, int], List[Finding]] = {}
    for f in findings:
        if f.port is not None:
            key = (f.asset_id, f.port)
            if key not in findings_by_asset_port:
                findings_by_asset_port[key] = []
            findings_by_asset_port[key].append(f)

    results: List[Dict[str, Any]] = []
    for svc in services:
        svc_findings = findings_by_asset_port.get((svc.asset_id, svc.port), [])
        finding_count = len(svc_findings)
        if svc_findings:
            best_f = max(svc_findings, key=lambda f: f.risk_score or 0)
            max_risk_score = best_f.risk_score or 0
            max_priority = best_f.priority
        else:
            max_risk_score = 0
            max_priority = None

        known_exploited_count = sum(1 for f in svc_findings if f.known_exploited)

        results.append(
            {
                "id": svc.id,
                "asset": svc.asset.hostname if svc.asset else None,
                "port": svc.port,
                "protocol": svc.protocol,
                "service_name": svc.service_name,
                "product": svc.product,
                "version": svc.version,
                "status": svc.status,
                "note": svc.note,
                "finding_count": finding_count,
                "max_risk_score": max_risk_score,
                "max_priority": max_priority,
                "known_exploited_count": known_exploited_count,
            }
        )

    return results


@router.get("/api/findings", response_model=List[Dict[str, Any]])
def get_findings(
    db: Session = Depends(get_db),
    dataset: str = Query(default="sample", description="Dataset to query: 'sample' or 'live'"),
) -> List[Dict[str, Any]]:
    """Retrieve findings for the given dataset sorted by risk score in descending order.

    Args:
        db (Session): SQLAlchemy database session.
        dataset (str): Dataset label to filter by ('sample' or 'live'). Defaults to 'sample'.

    Returns:
        List[Dict[str, Any]]: List of finding dictionaries including associated asset hostname.
    """
    findings = (
        db.query(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(Asset.dataset == dataset)
        .order_by(Finding.risk_score.desc().nullslast())
        .all()
    )
    return [
        {
            "id": finding.id,
            "asset_id": finding.asset_id,
            "asset": finding.asset.hostname if finding.asset else None,
            "port": finding.port,
            "product": finding.product,
            "version": finding.version,
            "cve_id": finding.cve_id,
            "cvss_score": finding.cvss_score,
            "severity": finding.severity,
            "known_exploited": finding.known_exploited,
            "risk_score": finding.risk_score,
            "priority": finding.priority,
            "confidence": finding.confidence,
        }
        for finding in findings
    ]


@router.get("/api/summary", response_model=Dict[str, int])
def get_summary(
    db: Session = Depends(get_db),
    dataset: str = Query(default="sample", description="Dataset to query: 'sample', 'live', or 'home'"),
) -> Dict[str, int]:
    """Retrieve summary metrics for assets, findings, services, and coverage breakdown.

    Args:
        db (Session): SQLAlchemy database session.
        dataset (str): Dataset label to filter by ('sample', 'live', or 'home'). Defaults to 'sample'.

    Returns:
        Dict[str, int]: Summary dictionary containing counts and coverage statistics.
    """
    total_assets = db.query(Asset).filter(Asset.dataset == dataset).count()
    findings = (
        db.query(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(Asset.dataset == dataset)
        .all()
    )
    total_findings = len(findings)

    critical_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "critical"
    )
    high_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "high"
    )
    medium_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "medium"
    )
    low_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "low"
    )

    services = (
        db.query(Service)
        .join(Asset, Service.asset_id == Asset.id)
        .filter(Asset.dataset == dataset)
        .all()
    )
    total_services = len(services)
    services_checked = sum(1 for s in services if s.status == "checked")
    services_unmatched = sum(1 for s in services if s.status == "unmatched")
    services_lookup_failed = sum(1 for s in services if s.status == "lookup_failed")
    known_exploited_count = sum(1 for f in findings if f.known_exploited)

    return {
        "total_assets": total_assets,
        "total_findings": total_findings,
        "critical_count": critical_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "total_services": total_services,
        "services_checked": services_checked,
        "services_unmatched": services_unmatched,
        "services_lookup_failed": services_lookup_failed,
        "known_exploited_count": known_exploited_count,
    }


@router.get("/api/report", response_class=HTMLResponse)
def get_report(
    db: Session = Depends(get_db),
    dataset: str = Query(default="sample", description="Dataset to query: 'sample', 'live', or 'home'"),
    full: int = Query(default=0, description="Set to 1 to show all findings without truncation"),
) -> HTMLResponse:
    """Generate a self-contained, printable HTML security assessment report for the given dataset.

    Queries assets, services, and findings filtered by dataset from the database, renders an HTML
    document with executive summary, asset inventory, service coverage, and risk-ranked findings tables,
    formatted with dark-mode styling matching the EASEMP dashboard.

    Args:
        db (Session): SQLAlchemy database session.
        dataset (str): Dataset label to filter by ('sample', 'live', or 'home'). Defaults to 'sample'.
        full (int): Set to 1 to list all findings without limiting to top 25. Defaults to 0.

    Returns:
        HTMLResponse: Self-contained HTML report string.
    """
    dataset_label = DATASET_LABELS.get(dataset, dataset.title())

    assets = db.query(Asset).filter(Asset.dataset == dataset).all()
    findings = (
        db.query(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(Asset.dataset == dataset)
        .order_by(Finding.risk_score.desc().nullslast())
        .all()
    )

    services = (
        db.query(Service)
        .join(Asset, Service.asset_id == Asset.id)
        .filter(Asset.dataset == dataset)
        .order_by(Asset.hostname.asc(), Service.port.asc())
        .all()
    )

    total_assets = len(assets)
    total_findings = len(findings)

    critical_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "critical"
    )
    high_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "high"
    )
    medium_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "medium"
    )
    low_count = sum(
        1 for f in findings if f.priority and f.priority.lower() == "low"
    )

    generated_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")

    # Build Asset Rows
    asset_rows_html = ""
    for asset in assets:
        finding_count = len(asset.findings)
        asset_rows_html += f"""
        <tr>
            <td>{asset.hostname or 'N/A'}</td>
            <td>{asset.ip or 'N/A'}</td>
            <td>{asset.exposure or 'N/A'}</td>
            <td>{asset.criticality if asset.criticality is not None else 'N/A'}</td>
            <td>{finding_count}</td>
        </tr>
        """

    # Helper for priority colors
    def get_priority_color(priority_str: str) -> str:
        p = (priority_str or "").lower()
        if p == "critical":
            return "#ef4444"
        elif p == "high":
            return "#f97316"
        elif p == "medium":
            return "#eab308"
        elif p == "low":
            return "#22c55e"
        return "#9ca3af"

    # Filter findings: top 25 by risk_score + every known_exploited finding (unless full=1)
    if full == 1 or total_findings <= 25:
        displayed_findings = findings
    else:
        top_25_ids = set(f.id for f in findings[:25])
        displayed_findings = [
            f for f in findings if f.id in top_25_ids or f.known_exploited
        ]

    # Build Finding Rows
    finding_rows_html = ""
    for f in displayed_findings:
        asset_name = f.asset.hostname if f.asset else "N/A"
        product_ver = f"{f.product or ''} {f.version or ''}".strip() or "N/A"
        p_color = get_priority_color(f.priority)
        finding_rows_html += f"""
        <tr>
            <td>{asset_name}</td>
            <td>{f.port if f.port is not None else 'N/A'}</td>
            <td>{product_ver}</td>
            <td>{f.cve_id or 'N/A'}</td>
            <td>{f.risk_score if f.risk_score is not None else 'N/A'}</td>
            <td style="color: {p_color}; font-weight: bold;">{f.priority or 'N/A'}</td>
        </tr>
        """

    # Build Service Coverage section
    unassessed_services = [s for s in services if s.status != "checked"]
    if unassessed_services:
        coverage_rows_html = ""
        for s in unassessed_services:
            asset_name = s.asset.hostname if s.asset else "N/A"
            product_ver = f"{s.product or ''} {s.version or ''}".strip() or "N/A"
            coverage_rows_html += f"""
            <tr>
                <td>{asset_name}</td>
                <td>{s.port}</td>
                <td>{product_ver}</td>
                <td><span class="badge badge-medium">{s.status}</span></td>
                <td>{s.note or 'N/A'}</td>
            </tr>
            """
        coverage_section_html = f"""
        <div class="section">
            <h2>Service Coverage</h2>
            <table>
                <thead>
                    <tr>
                        <th>Asset</th>
                        <th>Port</th>
                        <th>Product/Version</th>
                        <th>Status</th>
                        <th>Note</th>
                    </tr>
                </thead>
                <tbody>
                    {coverage_rows_html}
                </tbody>
            </table>
        </div>
        """
    else:
        coverage_section_html = """
        <div class="section">
            <h2>Service Coverage</h2>
            <div class="summary-box">
                <p class="summary-line">All services were assessed.</p>
            </div>
        </div>
        """

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>EASEMP Security Assessment Report</title>
    <style>
        body {{
            background-color: #0f172a;
            color: #f8fafc;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            margin: 0;
            padding: 40px 20px;
        }}
        .report-container {{
            max-width: 1000px;
            margin: 0 auto;
            background-color: #0f172a;
        }}
        h1 {{
            color: #f8fafc;
            font-size: 1.75rem;
            margin-top: 0;
            margin-bottom: 8px;
            border-bottom: 2px solid #334155;
            padding-bottom: 16px;
        }}
        .timestamp {{
            color: #94a3b8;
            font-size: 0.9rem;
            margin-bottom: 28px;
        }}
        .section {{
            margin-bottom: 32px;
        }}
        h2 {{
            color: #cbd5e1;
            font-size: 1.3rem;
            margin-bottom: 12px;
        }}
        .summary-box {{
            background-color: #1e293b;
            border: 1px solid #334155;
            border-radius: 8px;
            padding: 20px;
            line-height: 1.6;
        }}
        .summary-line {{
            font-size: 1.05rem;
            color: #e2e8f0;
            margin: 0;
        }}
        .badge {{
            font-weight: bold;
            padding: 2px 6px;
            border-radius: 4px;
        }}
        .badge-critical {{ color: #ef4444; }}
        .badge-high {{ color: #f97316; }}
        .badge-medium {{ color: #eab308; }}
        .badge-low {{ color: #22c55e; }}

        table {{
            width: 100%;
            border-collapse: collapse;
            background-color: #1e293b;
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid #334155;
            margin-top: 8px;
        }}
        th {{
            background-color: #0f172a;
            color: #94a3b8;
            text-transform: uppercase;
            font-size: 0.75rem;
            letter-spacing: 0.05em;
            padding: 12px 16px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }}
        td {{
            padding: 12px 16px;
            border-bottom: 1px solid #334155;
            color: #e2e8f0;
            font-size: 0.9rem;
        }}
        tr:last-child td {{
            border-bottom: none;
        }}
        .closing-note {{
            margin-top: 40px;
            padding: 16px 20px;
            background-color: #1e293b;
            border-left: 4px solid #38bdf8;
            border-radius: 4px;
            color: #94a3b8;
            font-size: 0.875rem;
            line-height: 1.5;
        }}

        @media print {{
            body {{
                background-color: #ffffff !important;
                color: #000000 !important;
            }}
            .report-container {{
                background-color: #ffffff !important;
            }}
            h1, h2, td, .summary-line {{
                color: #000000 !important;
            }}
            th {{
                background-color: #f1f5f9 !important;
                color: #475569 !important;
            }}
            table, .summary-box, .closing-note {{
                background-color: #ffffff !important;
                border-color: #cbd5e1 !important;
            }}
        }}
    </style>
</head>
<body>
    <div class="report-container">
        <h1>Enterprise Attack Surface & Exposure Management Platform — Security Assessment Report</h1>
        <div class="timestamp">Generated timestamp: {generated_timestamp} &nbsp;|&nbsp; Dataset: {dataset_label}</div>

        <div class="section">
            <h2>Executive Summary</h2>
            <div class="summary-box">
                <p class="summary-line">
                    <strong>Total Assets:</strong> {total_assets} &nbsp;|&nbsp; 
                    <strong>Total Findings:</strong> {total_findings} &nbsp;|&nbsp; 
                    <strong>Breakdown:</strong> 
                    <span class="badge badge-critical">Critical: {critical_count}</span>, 
                    <span class="badge badge-high">High: {high_count}</span>, 
                    <span class="badge badge-medium">Medium: {medium_count}</span>, 
                    <span class="badge badge-low">Low: {low_count}</span>
                </p>
            </div>
        </div>

        <div class="section">
            <h2>Asset Inventory</h2>
            <table>
                <thead>
                    <tr>
                        <th>Hostname</th>
                        <th>IP</th>
                        <th>Exposure</th>
                        <th>Criticality</th>
                        <th>Findings</th>
                    </tr>
                </thead>
                <tbody>
                    {asset_rows_html}
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>Findings</h2>
            <p style="color: #94a3b8; font-size: 0.9rem; margin-top: -4px; margin-bottom: 8px;">
                Showing {len(displayed_findings)} of {total_findings} findings
            </p>
            <table>
                <thead>
                    <tr>
                        <th>Asset</th>
                        <th>Port</th>
                        <th>Product/Version</th>
                        <th>CVE</th>
                        <th>Risk Score</th>
                        <th>Priority</th>
                    </tr>
                </thead>
                <tbody>
                    {finding_rows_html}
                </tbody>
            </table>
        </div>

        {coverage_section_html}

        <div class="section">
            <h2>Method and Limitations</h2>
            <div class="summary-box">
                <p class="summary-line" style="font-size: 0.95rem; color: #cbd5e1;">
                    Findings come from matching banner-reported upstream versions against NVD; distribution packages such as Ubuntu backport security fixes, so some matches may already be patched (see the confidence value); services marked not assessed are not necessarily safe.
                </p>
            </div>
        </div>

        <div class="closing-note">
            This report was generated by the EASEMP platform based on automated discovery and risk scoring. Findings should be validated by a security analyst before remediation action.
        </div>
    </div>
</body>
</html>
"""
    return HTMLResponse(content=html_content)
