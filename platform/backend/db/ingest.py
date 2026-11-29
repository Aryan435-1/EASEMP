"""Data ingestion module for populating PostgreSQL from recon and risk engine JSON files.

Bridges the risk engine's JSON output into the platform's PostgreSQL database by
reading recon data and scored findings output for each dataset (sample and live),
mapping assets to findings, and storing them using SQLAlchemy ORM models.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .database import Base, SessionLocal, engine
from .models import Asset, Finding, Service

# Asset business criticality ratings (0-10)
ASSET_CRITICALITY: Dict[str, int] = {
    "api.lab.local": 8,
    "db01.lab.local": 9,
    "vpn01.lab.local": 7,
}
DEFAULT_CRITICALITY: int = 5


def ingest_data() -> None:
    """Ingest asset recon data and risk engine findings into PostgreSQL database.

    Drops and recreates all tables, then processes each dataset (sample, live, home).
    For each dataset, reads the corresponding recon and findings JSON files,
    creates Asset and Service rows tagged with the dataset name, updates service
    coverage status and notes from findings output, and creates Finding rows.
    Missing files are warned about and skipped without crashing.
    """
    # 1. Drop all tables then recreate them (clean slate)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    # Determine paths relative to repository root
    current_dir = Path(__file__).resolve().parent
    repo_root = current_dir.parent.parent.parent

    # 2. Dataset definitions: (name, recon_path, findings_path)
    DATASETS: List[Tuple[str, Path, Path]] = [
        (
            "sample",
            repo_root / "shared" / "sample_data" / "sample_recon_output.json",
            repo_root / "risk-engine" / "findings_output_sample.json",
        ),
        (
            "live",
            repo_root / "shared" / "sample_data" / "live_recon_output.json",
            repo_root / "risk-engine" / "findings_output_live.json",
        ),
        (
            "lab",
            repo_root / "private" / "lab_recon_output.json",
            repo_root / "private" / "lab_findings_output.json",
        ),
        (
            "home",
            repo_root / "private" / "home_recon_output.json",
            repo_root / "private" / "home_findings_output.json",
        ),
    ]

    # 3. Open a database session
    db = SessionLocal()

    try:
        for dataset_name, recon_path, findings_path in DATASETS:
            # Skip dataset if either file is missing
            if not recon_path.exists():
                print(f"Warning: [{dataset_name}] Recon file not found: {recon_path}. Skipping.")
                continue
            if not findings_path.exists():
                print(f"Warning: [{dataset_name}] Findings file not found: {findings_path}. Skipping.")
                continue

            # Read recon output JSON
            with open(recon_path, "r", encoding="utf-8") as f:
                recon_data: List[Dict[str, Any]] = json.load(f)

            # Build hostname->id map and (hostname, port)->Service map per dataset
            hostname_to_id: Dict[str, int] = {}
            service_map: Dict[Tuple[str, int], Service] = {}
            assets_ingested_count = 0
            services_ingested_count = 0

            for item in recon_data:
                asset_info = item.get("asset", {})
                hostname = asset_info.get("hostname")
                if not hostname or hostname in hostname_to_id:
                    continue

                ip = asset_info.get("ip")
                exposure = asset_info.get("exposure")
                raw_crit = asset_info.get("criticality")
                if isinstance(raw_crit, int) and not isinstance(raw_crit, bool):
                    criticality = max(0, min(raw_crit, 10))
                else:
                    criticality = ASSET_CRITICALITY.get(hostname, DEFAULT_CRITICALITY)

                vendor = asset_info.get("vendor") or None
                role = asset_info.get("role") or None

                asset_obj = Asset(
                    hostname=hostname,
                    ip=ip,
                    exposure=exposure,
                    criticality=criticality,
                    dataset=dataset_name,
                    vendor=vendor,
                    role=role,
                )
                db.add(asset_obj)
                db.flush()  # Flush to generate asset_obj.id

                hostname_to_id[hostname] = asset_obj.id
                assets_ingested_count += 1

                # Create Service rows for each service in the recon asset
                for svc in item.get("services", []):
                    port = svc.get("port")
                    if port is None:
                        continue
                    service_obj = Service(
                        asset_id=asset_obj.id,
                        port=port,
                        protocol=svc.get("protocol"),
                        service_name=svc.get("service_name"),
                        product=svc.get("product"),
                        version=svc.get("version"),
                        status="unmatched",
                        note="no coverage information - re-run risk-engine main.py for this dataset",
                    )
                    db.add(service_obj)
                    service_map[(hostname, port)] = service_obj
                    services_ingested_count += 1

            # Read findings output JSON
            with open(findings_path, "r", encoding="utf-8") as f:
                findings_data: List[Dict[str, Any]] = json.load(f)

            # Update service coverage status/note and create Finding records
            findings_ingested_count = 0

            for entry in findings_data:
                hostname = entry.get("asset")
                if not hostname or hostname not in hostname_to_id:
                    print(
                        f"Warning: [{dataset_name}] Asset '{hostname}' not found in asset mapping. "
                        "Skipping findings."
                    )
                    continue

                asset_id = hostname_to_id[hostname]
                port = entry.get("port")
                product = entry.get("product")
                version = entry.get("version")

                if port is not None and (hostname, port) in service_map:
                    svc = service_map[(hostname, port)]
                    svc.status = entry.get("status", "checked")
                    svc.note = entry.get("note")
                else:
                    print(
                        f"Warning: [{dataset_name}] Service on asset '{hostname}' port {port} "
                        "not found in recon service mapping."
                    )

                for finding_dict in entry.get("findings", []):
                    finding_obj = Finding(
                        asset_id=asset_id,
                        port=port,
                        product=product,
                        version=version,
                        cve_id=finding_dict.get("cve_id"),
                        cvss_score=finding_dict.get("cvss_score"),
                        severity=finding_dict.get("severity"),
                        known_exploited=finding_dict.get("known_exploited"),
                        risk_score=finding_dict.get("risk_score"),
                        priority=finding_dict.get("priority"),
                        confidence=finding_dict.get("confidence"),
                    )
                    db.add(finding_obj)
                    findings_ingested_count += 1

            # 4. Print per-dataset summary
            print(
                f"[{dataset_name}] Ingested {assets_ingested_count} assets, "
                f"{services_ingested_count} services and {findings_ingested_count} findings."
            )

        db.commit()

    except Exception as e:
        db.rollback()
        raise e
    finally:
        db.close()


if __name__ == "__main__":
    ingest_data()
