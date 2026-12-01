"""Offline test suite for coverage reporting in Risk Engine.

Tests honest coverage reporting across different service input cases:
1. PostgreSQL with no version and wildcard CPE -> unmatched, 0 findings.
2. Microsoft Windows RPC with empty version and no CPEs -> unmatched, 0 findings.
3. Foo with version range -> unmatched, 0 findings.
4. nginx 1.18.0 in mock mode -> checked with 1 finding.
5. process_recon_output with mock-mode asset having two services (one known, one unknown)
   -> 1 AssetFindings, coverage list has 2 entries, both 'checked'.
"""

import sys
import types
from typing import Tuple

from cve_correlation import correlate_service
from main import process_recon_output


def test_postgresql_wildcard_cpe_unmatched() -> Tuple[bool, str]:
    """Test PostgreSQL with empty version and wildcard CPE produces status unmatched with 0 findings."""
    desc = "PostgreSQL DB with empty version and wildcard CPE yields status 'unmatched' and 0 findings"
    try:
        corr = correlate_service(
            "PostgreSQL DB", "", ["cpe:/a:postgresql:postgresql"], source="nvd"
        )
        assert corr.status == "unmatched", f"Expected status 'unmatched', got {corr.status!r}"
        assert len(corr.findings) == 0, f"Expected 0 findings, got {len(corr.findings)}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_windows_rpc_empty_version_unmatched() -> Tuple[bool, str]:
    """Test Microsoft Windows RPC with empty version and no CPE yields status unmatched."""
    desc = "Microsoft Windows RPC with empty version and no CPE yields status 'unmatched'"
    try:
        corr = correlate_service("Microsoft Windows RPC", "", [], source="nvd")
        assert corr.status == "unmatched", f"Expected status 'unmatched', got {corr.status!r}"
        assert len(corr.findings) == 0, f"Expected 0 findings, got {len(corr.findings)}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_version_range_unmatched() -> Tuple[bool, str]:
    """Test Foo with a version range yields status unmatched without network query."""
    desc = "Foo with version range '9.6.0 or later' yields status 'unmatched'"
    try:
        corr = correlate_service(
            "Foo", "9.6.0 or later", ["cpe:/a:foo:foo:9.6.0"], source="nvd"
        )
        assert corr.status == "unmatched", f"Expected status 'unmatched', got {corr.status!r}"
        assert len(corr.findings) == 0, f"Expected 0 findings, got {len(corr.findings)}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_mock_mode_checked_with_finding() -> Tuple[bool, str]:
    """Test nginx 1.18.0 in mock mode yields status checked with 1 finding."""
    desc = "nginx 1.18.0 in mock mode yields status 'checked' with 1 finding"
    try:
        corr = correlate_service("nginx", "1.18.0", None, source="mock")
        assert corr.status == "checked", f"Expected status 'checked', got {corr.status!r}"
        assert len(corr.findings) == 1, f"Expected 1 finding, got {len(corr.findings)}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_process_recon_output_coverage() -> Tuple[bool, str]:
    """Test process_recon_output on one asset with two services populates coverage properly."""
    desc = (
        "process_recon_output with 1 known and 1 unknown service returns 1 AssetFindings "
        "and 2 'checked' coverage entries"
    )
    try:
        recon_data = [
            {
                "asset": {
                    "hostname": "mock.lab.local",
                    "ip": "10.0.0.99",
                    "exposure": "internal",
                },
                "services": [
                    {
                        "port": 80,
                        "protocol": "tcp",
                        "service_name": "http",
                        "product": "nginx",
                        "version": "1.18.0",
                        "banner": "",
                    },
                    {
                        "port": 8080,
                        "protocol": "tcp",
                        "service_name": "http-alt",
                        "product": "unknown_app",
                        "version": "1.0.0",
                        "banner": "",
                    },
                ],
            }
        ]
        coverage: list[dict] = []
        results = process_recon_output(
            recon_data, cve_source="mock", coverage=coverage
        )

        assert len(results) == 1, f"Expected 1 AssetFindings, got {len(results)}"
        assert results[0].asset == "mock.lab.local"
        assert results[0].port == 80
        assert results[0].product == "nginx"

        assert len(coverage) == 2, f"Expected 2 coverage entries, got {len(coverage)}"
        assert coverage[0]["status"] == "checked", (
            f"Expected coverage[0] status 'checked', got {coverage[0]['status']!r}"
        )
        assert coverage[1]["status"] == "checked", (
            f"Expected coverage[1] status 'checked', got {coverage[1]['status']!r}"
        )
        assert coverage[0]["port"] == 80
        assert coverage[1]["port"] == 8080

        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_vsftpd_beasts_name_mapping_fallback() -> Tuple[bool, str]:
    """Test NVD mode tries name-mapped 'beasts:vsftpd' even when Nmap supplies 'vsftpd:vsftpd'."""
    desc = "vsftpd 2.3.4 with Nmap CPE still matches beasts:vsftpd via name mapping"
    prev_cache = sys.modules.get("nvd_cache")
    prev_client = sys.modules.get("nvd_client")
    try:
        fake_cache = types.ModuleType("nvd_cache")
        fake_cache.get_cached_cves = lambda _prod, _ver: None
        fake_cache.store_cves_in_cache = lambda _prod, _ver, _cves: None

        fake_client = types.ModuleType("nvd_client")

        class FakeNVDError(Exception):
            pass

        def fake_fetch(cpe23: str) -> list[dict]:
            if ":beasts:vsftpd:" in cpe23:
                return [
                    {
                        "cve_id": "CVE-2011-2523",
                        "cvss_score": 10.0,
                        "severity": "Critical",
                        "known_exploited": True,
                    }
                ]
            return []

        fake_client.NVDError = FakeNVDError
        fake_client.fetch_cves_for_cpe = fake_fetch

        sys.modules["nvd_cache"] = fake_cache
        sys.modules["nvd_client"] = fake_client

        corr = correlate_service(
            "vsftpd", "2.3.4", ["cpe:/a:vsftpd:vsftpd:2.3.4"], "nvd"
        )
        assert corr.status == "checked", f"Expected status 'checked', got {corr.status!r}"
        assert len(corr.findings) == 1, f"Expected 1 finding, got {len(corr.findings)}"
        assert corr.findings[0].cve_id == "CVE-2011-2523", (
            f"Expected CVE-2011-2523, got {corr.findings[0].cve_id!r}"
        )
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"
    finally:
        if prev_cache is None:
            sys.modules.pop("nvd_cache", None)
        else:
            sys.modules["nvd_cache"] = prev_cache
        if prev_client is None:
            sys.modules.pop("nvd_client", None)
        else:
            sys.modules["nvd_client"] = prev_client


def run_all_tests():
    tests = [
        test_postgresql_wildcard_cpe_unmatched,
        test_windows_rpc_empty_version_unmatched,
        test_version_range_unmatched,
        test_mock_mode_checked_with_finding,
        test_process_recon_output_coverage,
        test_vsftpd_beasts_name_mapping_fallback,
    ]

    passed_count = 0
    total_tests = len(tests)

    for test in tests:
        passed, message = test()
        print(message)
        if passed:
            passed_count += 1

    print(f"\n{passed_count}/{total_tests} tests passed")
    if passed_count != total_tests:
        exit(1)


if __name__ == "__main__":
    run_all_tests()
