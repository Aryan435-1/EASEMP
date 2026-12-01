"""Unit test suite for cpe_utils pure helper functions.

Tests CPE 2.2 to 2.3 conversion, filtering, candidate generation, and cache keys:
1. cpe22_to_cpe23 Apache and OpenSSH conversions.
2. application_cpes filtering out OS and hardware CPEs.
3. candidate_cpes expansion for OpenSSH and Apache.
4. clean_version extraction for package and distro version strings.
5. has_distro_suffix detection.
6. candidates_from_name with known product.
7. candidates_from_name with unknown product.
8. cpe_cache_key for split patch-level spelling.
"""

from typing import Tuple

from cpe_utils import (
    application_cpes,
    candidate_cpes,
    candidates_from_name,
    clean_version,
    cpe22_to_cpe23,
    cpe_cache_key,
    cpe_version_is_specific,
    has_distro_suffix,
    is_specific_version,
)


def test_cpe22_to_cpe23_conversions() -> Tuple[bool, str]:
    desc = "cpe22_to_cpe23 converts Apache and OpenSSH CPE 2.2 URIs to CPE 2.3"
    try:
        apache_expected = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
        apache_actual = cpe22_to_cpe23("cpe:/a:apache:http_server:2.4.7")
        assert apache_actual == apache_expected, f"Expected {apache_expected!r}, got {apache_actual!r}"

        openssh_expected = "cpe:2.3:a:openbsd:openssh:6.6.1p1:*:*:*:*:*:*:*"
        openssh_actual = cpe22_to_cpe23("cpe:/a:openbsd:openssh:6.6.1p1")
        assert openssh_actual == openssh_expected, f"Expected {openssh_expected!r}, got {openssh_actual!r}"

        already_23 = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
        assert cpe22_to_cpe23(already_23) == already_23, "CPE 2.3 input should be returned unchanged"

        assert cpe22_to_cpe23("invalid_cpe") is None, "Non-CPE string should return None"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_application_cpes_filtering() -> Tuple[bool, str]:
    desc = "application_cpes drops OS and hardware CPEs, keeping only application CPEs"
    try:
        input_cpes = [
            "cpe:/a:apache:http_server:2.4.7",
            "cpe:/o:linux:linux_kernel",
            "cpe:2.3:a:openbsd:openssh:6.6.1p1:*:*:*:*:*:*:*",
            "cpe:/h:intel:core_i7",
        ]
        expected = [
            "cpe:/a:apache:http_server:2.4.7",
            "cpe:2.3:a:openbsd:openssh:6.6.1p1:*:*:*:*:*:*:*",
        ]
        actual = application_cpes(input_cpes)
        assert actual == expected, f"Expected {expected!r}, got {actual!r}"
        assert "cpe:/o:linux:linux_kernel" not in actual, "Failed to drop OS CPE"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_candidate_cpes_expansion() -> Tuple[bool, str]:
    desc = "candidate_cpes returns 2 results for OpenSSH 6.6.1p1 and 1 for Apache 2.4.7"
    try:
        ssh_input = "cpe:2.3:a:openbsd:openssh:6.6.1p1:*:*:*:*:*:*:*"
        ssh_candidates = candidate_cpes(ssh_input)
        assert len(ssh_candidates) == 2, f"Expected 2 OpenSSH candidates, got {len(ssh_candidates)}"
        assert ssh_candidates[0] == ssh_input, "First candidate should be input unchanged"
        assert ssh_candidates[1] == "cpe:2.3:a:openbsd:openssh:6.6.1:p1:*:*:*:*:*:*", (
            f"Expected split patch level candidate, got {ssh_candidates[1]!r}"
        )

        apache_input = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
        apache_candidates = candidate_cpes(apache_input)
        assert len(apache_candidates) == 1, f"Expected 1 Apache candidate, got {len(apache_candidates)}"
        assert apache_candidates == [apache_input]

        mysql_input = "cpe:2.3:a:mysql:mysql:5.0.51a-3ubuntu5:*:*:*:*:*:*:*"
        mysql_candidates = candidate_cpes(mysql_input)
        mysql_plain = "cpe:2.3:a:mysql:mysql:5.0.51a:*:*:*:*:*:*:*"
        assert mysql_plain in mysql_candidates, (
            f"Expected {mysql_plain!r} in {mysql_candidates!r}"
        )
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_clean_version_examples() -> Tuple[bool, str]:
    desc = "clean_version correctly cleans distro-decorated version strings"
    try:
        v1 = clean_version("6.6.1p1 Ubuntu 2ubuntu2.13")
        assert v1 == "6.6.1p1", f"Expected '6.6.1p1', got {v1!r}"

        v2 = clean_version("5.7.31-0ubuntu0.18.04.1")
        assert v2 == "5.7.31", f"Expected '5.7.31', got {v2!r}"

        v3 = clean_version("unknown")
        assert v3 == "", f"Expected '', got {v3!r}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_has_distro_suffix() -> Tuple[bool, str]:
    desc = "has_distro_suffix returns True for distro decorated strings and False for plain versions"
    try:
        assert has_distro_suffix("6.6.1p1 Ubuntu 2ubuntu2.13") is True, (
            "Expected True for '6.6.1p1 Ubuntu 2ubuntu2.13'"
        )
        assert has_distro_suffix("2.4.7") is False, (
            "Expected False for '2.4.7'"
        )
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_candidates_from_name_known_product() -> Tuple[bool, str]:
    desc = "candidates_from_name('Apache httpd', '2.4.7') contains the Apache 2.3 string"
    try:
        candidates = candidates_from_name("Apache httpd", "2.4.7")
        expected_cpe = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
        assert expected_cpe in candidates, f"Expected {expected_cpe!r} in {candidates!r}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_candidates_from_name_unknown_product() -> Tuple[bool, str]:
    desc = "candidates_from_name('Unknown Thing', '1.0') returns empty list"
    try:
        candidates = candidates_from_name("Unknown Thing", "1.0")
        assert candidates == [], f"Expected [], got {candidates!r}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_cpe_cache_key_split_spelling() -> Tuple[bool, str]:
    desc = "cpe_cache_key for OpenSSH split spelling returns ('openbsd:openssh', '6.6.1:p1')"
    try:
        split_cpe = "cpe:2.3:a:openbsd:openssh:6.6.1:p1:*:*:*:*:*:*"
        key = cpe_cache_key(split_cpe)
        expected = ("openbsd:openssh", "6.6.1:p1")
        assert key == expected, f"Expected {expected!r}, got {key!r}"

        standard_cpe = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
        assert cpe_cache_key(standard_cpe) == ("apache:http_server", "2.4.7")

        non_cpe = "non_cpe_identifier"
        assert cpe_cache_key(non_cpe) == ("non_cpe_identifier", "")
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_is_specific_version() -> Tuple[bool, str]:
    desc = "is_specific_version correctly identifies specific versions vs wildcards or ranges"
    try:
        assert is_specific_version("2.4.7") is True, "Expected True for '2.4.7'"
        assert is_specific_version("6.6.1p1 Ubuntu 2ubuntu2.13") is True, (
            "Expected True for '6.6.1p1 Ubuntu 2ubuntu2.13'"
        )
        assert is_specific_version("5.7.31-0ubuntu0.18.04.1") is True, (
            "Expected True for '5.7.31-0ubuntu0.18.04.1'"
        )

        assert is_specific_version("") is False, "Expected False for ''"
        assert is_specific_version("*") is False, "Expected False for '*'"
        assert is_specific_version("9.6.0 or later") is False, "Expected False for '9.6.0 or later'"
        assert is_specific_version("1.14.0 - 1.17.x") is False, "Expected False for '1.14.0 - 1.17.x'"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_cpe_version_is_specific() -> Tuple[bool, str]:
    desc = "cpe_version_is_specific identifies whether CPE 2.3 version field is specific"
    try:
        apache_cpe = "cpe:2.3:a:apache:http_server:2.4.7:*:*:*:*:*:*:*"
        assert cpe_version_is_specific(apache_cpe) is True, f"Expected True for {apache_cpe!r}"

        postgres_wildcard = "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"
        assert cpe_version_is_specific(postgres_wildcard) is False, (
            f"Expected False for {postgres_wildcard!r}"
        )
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def test_candidates_from_name_vsftpd() -> Tuple[bool, str]:
    desc = "candidates_from_name('vsftpd', '2.3.4') contains the beasts vsftpd 2.3 string"
    try:
        candidates = candidates_from_name("vsftpd", "2.3.4")
        expected_cpe = "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*"
        assert expected_cpe in candidates, f"Expected {expected_cpe!r} in {candidates!r}"
        return True, f"PASS: {desc}"
    except Exception as e:
        return False, f"FAIL: {desc} - {e}"


def run_all_tests():
    tests = [
        test_cpe22_to_cpe23_conversions,
        test_application_cpes_filtering,
        test_candidate_cpes_expansion,
        test_clean_version_examples,
        test_has_distro_suffix,
        test_candidates_from_name_known_product,
        test_candidates_from_name_unknown_product,
        test_candidates_from_name_vsftpd,
        test_cpe_cache_key_split_spelling,
        test_is_specific_version,
        test_cpe_version_is_specific,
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
