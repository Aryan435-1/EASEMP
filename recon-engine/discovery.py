"""Host discovery module for Recon Engine.

Performs ping/ARP sweeps without port scanning to discover active hosts on a network.
"""

import ipaddress
from typing import Any, Dict, List, Optional
import nmap


def discover_hosts(
    network: str, exclude: Optional[List[str]] = None
) -> List[Dict[str, str]]:
    """Discover active hosts on a network using Nmap ping scan (-sn).

    :param network: Target CIDR network string or IP range.
    :param exclude: Optional list of IPs or CIDR networks to exclude.
    :return: List of dicts with keys 'ip', 'name', 'vendor', sorted by IP address.
    """
    try:
        scanner = nmap.PortScanner()
        scanner.scan(hosts=network, arguments="-sn -T3")

        exclude_networks: List[Any] = []
        if exclude:
            for item in exclude:
                if not item:
                    continue
                try:
                    exclude_networks.append(
                        ipaddress.ip_network(item.strip(), strict=False)
                    )
                except ValueError as e:
                    print(f"Warning: Invalid exclude target '{item}': {e}")

        discovered: List[Dict[str, str]] = []
        for host in scanner.all_hosts():
            if scanner[host].state() != "up":
                continue

            host_addr = ipaddress.ip_address(host)
            if any(host_addr in excl_net for excl_net in exclude_networks):
                continue

            name = scanner[host].hostname() or ""
            vendor_dict = scanner[host].get("vendor", {})
            vendor = ""
            if isinstance(vendor_dict, dict) and vendor_dict:
                vendor = next(iter(vendor_dict.values()), "") or ""

            discovered.append({
                "ip": host,
                "name": name,
                "vendor": vendor,
            })

        discovered.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
        return discovered

    except Exception as e:
        print(f"Error during host discovery on {network}: {e}")
        return []
