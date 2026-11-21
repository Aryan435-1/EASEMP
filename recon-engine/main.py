"""Main recon pipeline module.

This module executes the full recon pipeline: DNS resolution -> host discovery ->
port scan -> HTTP enumeration -> technology fingerprinting -> schema-compliant JSON output.
"""

import argparse
import concurrent.futures
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from discovery import discover_hosts
from dns_enum import resolve_hostname
from port_scan import scan_ports
from scope_guard import check_scope
from service_enum import enumerate_http_services
from tech_fingerprint import fingerprint_all


def scan_host(ip: str) -> list[dict]:
    """Scan a target IP for open ports, enumerate HTTP services, and fingerprint technologies.

    :param ip: Target IP address to scan.
    :return: List of service dictionaries with standard schema fields.
    """
    scanned_ports = scan_ports(ip)
    enriched_ports = enumerate_http_services(ip, scanned_ports)
    fingerprinted_ports = fingerprint_all(enriched_ports)

    services: list[dict] = []
    for port_info in fingerprinted_ports:
        services.append({
            "port": port_info.get("port"),
            "protocol": port_info.get("protocol"),
            "service_name": port_info.get("service_name"),
            "product": port_info.get("product", ""),
            "version": port_info.get("version", ""),
            "banner": port_info.get("banner", ""),
            "cpes": port_info.get("cpes", []),
        })

    return services


def run_recon(hostname: str, exposure: str = "external") -> dict:
    """Executes the complete reconnaissance pipeline for a single target hostname.

    :param hostname: Target domain or hostname to scan.
    :param exposure: Exposure type ('external' or 'internal').
    :return: Schema-compliant dictionary for one asset, or empty dict if resolution fails.
    """
    dns_result = resolve_hostname(hostname)
    if not dns_result.get("resolved"):
        print(f"Error: Unable to resolve hostname '{hostname}': {dns_result.get('error')}")
        return {}

    ip = dns_result["ip"]
    services = scan_host(ip)

    return {
        "asset": {
            "hostname": hostname,
            "ip": ip,
            "exposure": exposure,
        },
        "services": services,
    }


def run_network_recon(
    hosts: list[dict],
    exposure: str,
    workers: int,
    criticality: dict[str, int],
    gateway: Optional[str],
) -> list[dict]:
    """Scan multiple hosts in parallel and produce schema-compliant asset entries.

    :param hosts: List of host dictionaries containing 'ip', and optional 'name' and 'vendor'.
    :param exposure: Exposure classification ('internal' or 'external').
    :param workers: Desired worker thread count (clamped to 1-5).
    :param criticality: Dictionary mapping IP addresses to business criticality (0-10).
    :param gateway: Optional gateway IP address.
    :return: List of asset dictionaries sorted by IP address.
    """
    effective_workers = max(1, min(workers, 5))
    total_hosts = len(hosts)
    results: list[tuple[dict, list[dict]]] = []
    completed_count = 0

    def _scan_one(h: dict) -> tuple[dict, list[dict]]:
        ip = h.get("ip", "")
        try:
            services = scan_host(ip)
            return h, services
        except Exception as e:
            print(f"Scan failed for {ip}: {e}")
            return h, []

    with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as executor:
        future_to_host = {executor.submit(_scan_one, h): h for h in hosts}
        for future in concurrent.futures.as_completed(future_to_host):
            h, services = future.result()
            completed_count += 1
            ip = h.get("ip", "")
            print(f"[{completed_count}/{total_hosts}] {ip}: {len(services)} open ports")
            results.append((h, services))

    # Sort results by IP address
    results.sort(key=lambda item: ipaddress.ip_address(item[0]["ip"]))

    used_hostnames: set[str] = set()
    assets: list[dict] = []

    for h, services in results:
        ip = h.get("ip", "")
        name = h.get("name", "").strip()
        if name and name not in used_hostnames:
            hostname = name
            used_hostnames.add(name)
        else:
            hostname = ip

        asset_info: dict[str, Any] = {
            "hostname": hostname,
            "ip": ip,
            "exposure": exposure,
        }

        if ip in criticality:
            asset_info["criticality"] = int(criticality[ip])

        vendor = h.get("vendor", "").strip()
        if vendor:
            asset_info["vendor"] = vendor

        if gateway and ip == gateway:
            asset_info["role"] = "gateway"

        assets.append({
            "asset": asset_info,
            "services": services,
        })

    return assets


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Recon Engine network scanner CLI")
    parser.add_argument("--target", default="scanme.nmap.org", help="Target hostname, IP, or CIDR network")
    parser.add_argument("--authorized", action="store_true", help="Explicit authorization flag for private networks")
    parser.add_argument("--exclude", action="append", default=[], help="Repeatable: IP or CIDR to exclude from discovery")
    parser.add_argument("--criticality", action="append", default=[], help="Repeatable: asset criticality rating (format: IP=0..10)")
    parser.add_argument("--gateway", default=None, help="Designate a specific IP as the network gateway")
    parser.add_argument("--workers", type=int, default=3, help="Worker thread count for parallel scanning (1-5)")
    parser.add_argument("--max-hosts", type=int, default=256, help="Maximum allowed hosts to scan in a network")
    parser.add_argument("--output", default=None, help="Custom output JSON path")

    args = parser.parse_args()

    # Parse and validate criticality ratings
    crit_dict: dict[str, int] = {}
    if args.criticality:
        for item in args.criticality:
            if "=" not in item:
                print(f"Error: Invalid --criticality format '{item}'. Expected IP=0..10")
                sys.exit(2)
            ip_str, val_str = item.split("=", 1)
            try:
                val = int(val_str)
                if not (0 <= val <= 10):
                    raise ValueError("Rating out of bounds")
                crit_dict[ip_str.strip()] = val
            except ValueError:
                print(f"Error: Invalid criticality rating in '{item}'. Must be an integer between 0 and 10.")
                sys.exit(2)

    # a. Scope check
    decision = check_scope(args.target, authorized=args.authorized, max_hosts=args.max_hosts)
    if not decision.allowed:
        print(f"REFUSED: {decision.reason}")
        sys.exit(2)

    # b. Output path resolution
    repo_root = Path(__file__).resolve().parent.parent
    if args.output:
        output_path = Path(args.output).resolve()
    else:
        if decision.exposure == "external":
            output_path = (repo_root / "shared" / "sample_data" / "live_recon_output.json").resolve()
        else:
            output_path = (repo_root / "private" / "home_recon_output.json").resolve()

    # Pre-scan check: internal results must not be placed in shared/
    shared_dir = (repo_root / "shared").resolve()
    if decision.exposure == "internal":
        try:
            output_path.relative_to(shared_dir)
            print("REFUSED: results of a private-network scan must not be written under shared/ (it is committed to git)")
            sys.exit(2)
        except ValueError:
            pass

    # c. Print one-line banner
    print(f"Target: {args.target} | Kind: {decision.kind} | Exposure: {decision.exposure} | Host count: {decision.host_count}")

    # d. Scan execution based on kind
    output_list: list[dict] = []
    if decision.kind == "hostname":
        recon_result = run_recon(args.target, exposure=decision.exposure)
        output_list = [recon_result] if recon_result else []
    elif decision.kind == "ip":
        hosts = [{"ip": args.target, "name": "", "vendor": ""}]
        output_list = run_network_recon(
            hosts,
            exposure=decision.exposure,
            workers=args.workers,
            criticality=crit_dict,
            gateway=args.gateway,
        )
    elif decision.kind == "network":
        discovered = discover_hosts(args.target, exclude=args.exclude)
        print(f"Host discovery complete: {len(discovered)} host(s) up.")
        output_list = run_network_recon(
            discovered,
            exposure=decision.exposure,
            workers=args.workers,
            criticality=crit_dict,
            gateway=args.gateway,
        )

    # e. Write output JSON and print completion summary
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_list, f, indent=2)

    total_assets = len(output_list)
    total_services = sum(len(asset.get("services", [])) for asset in output_list)
    print(f"Recon complete. Wrote {total_assets} assets with {total_services} total services to {output_path}")
