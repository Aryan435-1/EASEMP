"""Test suite for scope_guard module.

Validates that check_scope correctly permits only authorized targets:
- scanme.nmap.org allowed and external without authorized
- case and trailing dot variations for allowed public hostnames
- arbitrary public hostnames refused
- public IPs and networks refused
- private networks refused without --authorized and allowed with it
- private IPs and loopback addresses allowed with --authorized
- size limits (default, user-specified, and hard cap)
- multicast, unspecified, IPv6, and empty targets refused
"""

from typing import Tuple
from scope_guard import check_scope


def test_scanme_allowed_without_authorized() -> Tuple[bool, str]:
    desc = "scanme.nmap.org is allowed as external without --authorized"
    try:
        decision = check_scope("scanme.nmap.org")
        assert decision.allowed is True, f"Expected allowed=True, got {decision.allowed}"
        assert decision.kind == "hostname", f"Expected kind='hostname', got {decision.kind}"
        assert decision.exposure == "external", f"Expected exposure='external', got {decision.exposure}"
        assert decision.host_count == 1, f"Expected host_count=1, got {decision.host_count}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_scanme_case_and_trailing_dot() -> Tuple[bool, str]:
    desc = "'SCANME.NMAP.ORG.' is normalized and allowed"
    try:
        decision = check_scope("SCANME.NMAP.ORG.")
        assert decision.allowed is True, f"Expected allowed=True, got {decision.allowed}"
        assert decision.kind == "hostname", f"Expected kind='hostname', got {decision.kind}"
        assert decision.exposure == "external", f"Expected exposure='external', got {decision.exposure}"
        assert decision.host_count == 1, f"Expected host_count=1, got {decision.host_count}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_example_com_refused() -> Tuple[bool, str]:
    desc = "Unauthorized public hostname example.com is refused"
    try:
        decision = check_scope("example.com")
        assert decision.allowed is False, f"Expected allowed=False, got {decision.allowed}"
        assert decision.kind == "hostname", f"Expected kind='hostname', got {decision.kind}"
        assert "not in the allowed public list" in decision.reason
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_public_ips_refused() -> Tuple[bool, str]:
    desc = "Public IP (8.8.8.8) and public network (8.8.8.0/24) are refused"
    try:
        d1 = check_scope("8.8.8.8", authorized=True)
        assert d1.allowed is False, f"Expected allowed=False for 8.8.8.8, got {d1.allowed}"
        assert d1.kind == "ip", f"Expected kind='ip', got {d1.kind}"
        assert "public addresses cannot be scanned by IP" in d1.reason

        d2 = check_scope("8.8.8.0/24", authorized=True)
        assert d2.allowed is False, f"Expected allowed=False for 8.8.8.0/24, got {d2.allowed}"
        assert d2.kind == "network", f"Expected kind='network', got {d2.kind}"
        assert "public addresses cannot be scanned by IP" in d2.reason
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_private_network_authorization() -> Tuple[bool, str]:
    desc = "192.168.1.0/24 refused without --authorized, allowed with --authorized"
    try:
        d_unauth = check_scope("192.168.1.0/24", authorized=False)
        assert d_unauth.allowed is False, f"Expected allowed=False without authorized"
        assert d_unauth.kind == "network"
        assert "require --authorized" in d_unauth.reason

        d_auth = check_scope("192.168.1.0/24", authorized=True)
        assert d_auth.allowed is True, f"Expected allowed=True with authorized"
        assert d_auth.kind == "network"
        assert d_auth.exposure == "internal"
        assert d_auth.host_count == 256, f"Expected host_count=256, got {d_auth.host_count}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_private_ip_authorized() -> Tuple[bool, str]:
    desc = "Private IP 192.168.1.5 allowed with authorized (kind ip, host_count 1)"
    try:
        decision = check_scope("192.168.1.5", authorized=True)
        assert decision.allowed is True, f"Expected allowed=True, got {decision.allowed}"
        assert decision.kind == "ip", f"Expected kind='ip', got {decision.kind}"
        assert decision.exposure == "internal", f"Expected exposure='internal', got {decision.exposure}"
        assert decision.host_count == 1, f"Expected host_count=1, got {decision.host_count}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_loopback_authorized() -> Tuple[bool, str]:
    desc = "Loopback IP 127.0.0.1 allowed with authorized"
    try:
        decision = check_scope("127.0.0.1", authorized=True)
        assert decision.allowed is True, f"Expected allowed=True, got {decision.allowed}"
        assert decision.kind == "ip", f"Expected kind='ip', got {decision.kind}"
        assert decision.exposure == "internal", f"Expected exposure='internal', got {decision.exposure}"
        assert decision.host_count == 1, f"Expected host_count=1, got {decision.host_count}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_network_too_large_default_limit() -> Tuple[bool, str]:
    desc = "10.0.0.0/8 refused as too large under default limit"
    try:
        decision = check_scope("10.0.0.0/8", authorized=True)
        assert decision.allowed is False, f"Expected allowed=False, got {decision.allowed}"
        assert decision.kind == "network", f"Expected kind='network', got {decision.kind}"
        assert "exceeds maximum allowed limit" in decision.reason
        assert "16777216" in decision.reason
        assert "256" in decision.reason
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_network_too_large_hard_cap() -> Tuple[bool, str]:
    desc = "10.0.0.0/16 refused even with max_hosts=65536 due to MAX_HOSTS_HARD"
    try:
        decision = check_scope("10.0.0.0/16", authorized=True, max_hosts=65536)
        assert decision.allowed is False, f"Expected allowed=False, got {decision.allowed}"
        assert decision.kind == "network", f"Expected kind='network', got {decision.kind}"
        assert "exceeds maximum allowed limit" in decision.reason
        assert "65536" in decision.reason
        assert "1024" in decision.reason
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_network_too_large_custom_limit() -> Tuple[bool, str]:
    desc = "192.168.1.0/24 refused with max_hosts=128"
    try:
        decision = check_scope("192.168.1.0/24", authorized=True, max_hosts=128)
        assert decision.allowed is False, f"Expected allowed=False, got {decision.allowed}"
        assert decision.kind == "network", f"Expected kind='network', got {decision.kind}"
        assert "exceeds maximum allowed limit" in decision.reason
        assert "256" in decision.reason
        assert "128" in decision.reason
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_special_and_invalid_targets_refused() -> Tuple[bool, str]:
    desc = "0.0.0.0/0, 224.0.0.0/24, ::1 and '' refused"
    try:
        d_unspec = check_scope("0.0.0.0/0", authorized=True)
        assert d_unspec.allowed is False
        assert "Multicast and unspecified" in d_unspec.reason

        d_multi = check_scope("224.0.0.0/24", authorized=True)
        assert d_multi.allowed is False
        assert "Multicast and unspecified" in d_multi.reason

        d_ipv6 = check_scope("::1", authorized=True)
        assert d_ipv6.allowed is False
        assert "IPv6 targets are not supported" in d_ipv6.reason

        d_empty = check_scope("", authorized=True)
        assert d_empty.allowed is False
        assert d_empty.kind == "invalid"
        assert "cannot be empty" in d_empty.reason

        d_whitespace = check_scope("   ", authorized=True)
        assert d_whitespace.allowed is False
        assert d_whitespace.kind == "invalid"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def run_all_tests():
    tests = [
        test_scanme_allowed_without_authorized,
        test_scanme_case_and_trailing_dot,
        test_example_com_refused,
        test_public_ips_refused,
        test_private_network_authorization,
        test_private_ip_authorized,
        test_loopback_authorized,
        test_network_too_large_default_limit,
        test_network_too_large_hard_cap,
        test_network_too_large_custom_limit,
        test_special_and_invalid_targets_refused,
    ]

    passed_count = 0
    total_tests = len(tests)

    for test in tests:
        passed, message = test()
        print(message)
        if passed:
            passed_count += 1

    print(f"\n{passed_count}/{total_tests} tests passed")


if __name__ == "__main__":
    run_all_tests()
