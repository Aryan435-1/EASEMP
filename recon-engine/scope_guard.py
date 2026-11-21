"""Scope guard for Recon Engine.

Enforces in code that scans only run against authorized targets.
"""

from dataclasses import dataclass
import ipaddress

# public hosts we have explicit permission to scan (the Nmap project's
# official test target). Extend only with hosts the operator owns or has
# written permission to scan.
ALLOWED_PUBLIC_HOSTS: frozenset[str] = frozenset({"scanme.nmap.org"})

MAX_HOSTS_DEFAULT: int = 256
MAX_HOSTS_HARD: int = 1024


@dataclass(frozen=True)
class ScopeDecision:
    """Outcome of checking whether a target is permitted for scanning."""

    allowed: bool
    reason: str
    kind: str  # "hostname", "ip", "network" or "invalid"
    exposure: str  # "internal", "external" or ""
    host_count: int


def check_scope(
    target: str,
    authorized: bool = False,
    max_hosts: int = MAX_HOSTS_DEFAULT,
) -> ScopeDecision:
    """Enforce scoping rules on scan targets.

    :param target: Hostname, IP address, or CIDR network to scan.
    :param authorized: Whether the user explicitly passed --authorized.
    :param max_hosts: Maximum permitted hosts for a network target.
    :return: ScopeDecision object detailing if target is allowed and its exposure.
    """
    if not isinstance(target, str):
        return ScopeDecision(
            allowed=False,
            reason="Target must be a string.",
            kind="invalid",
            exposure="",
            host_count=0,
        )

    cleaned = target.strip()
    if not cleaned:
        return ScopeDecision(
            allowed=False,
            reason="Target cannot be empty.",
            kind="invalid",
            exposure="",
            host_count=0,
        )

    try:
        net = ipaddress.ip_network(cleaned, strict=False)
        kind = "ip" if net.num_addresses == 1 else "network"

        if isinstance(net, ipaddress.IPv6Network):
            return ScopeDecision(
                allowed=False,
                reason="IPv6 targets are not supported.",
                kind=kind,
                exposure="",
                host_count=net.num_addresses,
            )

        if net.is_multicast or net.is_unspecified or net.network_address.is_unspecified:
            return ScopeDecision(
                allowed=False,
                reason="Multicast and unspecified addresses are not allowed.",
                kind=kind,
                exposure="",
                host_count=net.num_addresses,
            )

        if not (net.is_private or net.is_loopback):
            return ScopeDecision(
                allowed=False,
                reason=(
                    "public addresses cannot be scanned by IP; only the hostnames "
                    "in ALLOWED_PUBLIC_HOSTS are permitted"
                ),
                kind=kind,
                exposure="",
                host_count=net.num_addresses,
            )

        if not authorized:
            return ScopeDecision(
                allowed=False,
                reason=(
                    "private ranges require --authorized (confirm you own this "
                    "network or have permission to scan it)"
                ),
                kind=kind,
                exposure="",
                host_count=net.num_addresses,
            )

        effective_limit = min(max_hosts, MAX_HOSTS_HARD)
        if net.num_addresses > effective_limit:
            return ScopeDecision(
                allowed=False,
                reason=(
                    f"Target size ({net.num_addresses} hosts) exceeds maximum "
                    f"allowed limit of {effective_limit} hosts."
                ),
                kind=kind,
                exposure="",
                host_count=net.num_addresses,
            )

        return ScopeDecision(
            allowed=True,
            reason=f"Target {cleaned} is an authorized internal target.",
            kind=kind,
            exposure="internal",
            host_count=net.num_addresses,
        )

    except ValueError:
        # Treat as a hostname
        hostname = cleaned.lower().rstrip(".")
        if hostname in ALLOWED_PUBLIC_HOSTS:
            return ScopeDecision(
                allowed=True,
                reason=f"Target hostname '{hostname}' is in ALLOWED_PUBLIC_HOSTS.",
                kind="hostname",
                exposure="external",
                host_count=1,
            )

        return ScopeDecision(
            allowed=False,
            reason=(
                "hostname is not in the allowed public list; for devices on your "
                "own network use their IP address"
            ),
            kind="hostname",
            exposure="",
            host_count=0,
        )
