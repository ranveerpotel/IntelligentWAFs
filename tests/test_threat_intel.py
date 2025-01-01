"""
Unit tests for the threat-intel service — rule generation and severity classification.
No Redis or external services required.
"""
from __future__ import annotations
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "threat-intel" / "src"))

import pytest
from rule_gen import WAFRuleGenerator, _severity_from_cvss, _rule_id_from_cve


# ─── Severity classification ───────────────────────────────────────────────

class TestSeverityFromCVSS:
    def test_critical(self):
        assert _severity_from_cvss(9.8) == "critical"
        assert _severity_from_cvss(9.0) == "critical"

    def test_high(self):
        assert _severity_from_cvss(8.5) == "high"
        assert _severity_from_cvss(7.0) == "high"

    def test_medium(self):
        assert _severity_from_cvss(5.5) == "medium"
        assert _severity_from_cvss(4.0) == "medium"

    def test_low(self):
        assert _severity_from_cvss(3.9) == "low"
        assert _severity_from_cvss(0.0) == "low"


# ─── Rule ID generation ────────────────────────────────────────────────────

class TestRuleIdFromCVE:
    def test_format(self):
        rule_id = _rule_id_from_cve("CVE-2024-1234", 0)
        assert rule_id.startswith("auto_CVE_2024_1234_")
        assert len(rule_id) > len("auto_CVE_2024_1234_")

    def test_deterministic(self):
        assert _rule_id_from_cve("CVE-2024-9999", 1) == _rule_id_from_cve("CVE-2024-9999", 1)

    def test_different_index_different_id(self):
        assert _rule_id_from_cve("CVE-2024-1234", 0) != _rule_id_from_cve("CVE-2024-1234", 1)


# ─── WAF rule generation ───────────────────────────────────────────────────

class TestWAFRuleGenerator:
    @pytest.fixture
    def gen(self):
        return WAFRuleGenerator()

    def test_generates_rule_per_pattern(self, gen):
        cve = {
            "cve_id": "CVE-2024-0001",
            "http_patterns": ["union select", "' OR '1'='1"],
            "attack_class": "sqli",
            "cvss_score": 9.1,
            "description": "SQL injection via login parameter",
        }
        rules = gen.generate_rules_from_cve(cve)
        assert len(rules) == 2

    def test_rule_fields_present(self, gen):
        cve = {
            "cve_id": "CVE-2024-0002",
            "http_patterns": ["<script>alert(1)</script>"],
            "attack_class": "xss",
            "cvss_score": 7.5,
        }
        rules = gen.generate_rules_from_cve(cve)
        assert len(rules) == 1
        rule = rules[0]
        for field in ("id", "name", "cve_id", "pattern", "severity", "status", "modsecurity_rule"):
            assert field in rule, f"Missing field: {field}"

    def test_new_rules_start_in_shadow(self, gen):
        cve = {
            "cve_id": "CVE-2024-0003",
            "http_patterns": ["../../etc/passwd"],
            "attack_class": "path_traversal",
            "cvss_score": 8.0,
        }
        rules = gen.generate_rules_from_cve(cve)
        assert all(r["status"] == "shadow" for r in rules)

    def test_critical_cvss_sets_critical_severity(self, gen):
        cve = {
            "cve_id": "CVE-2024-0004",
            "http_patterns": ["cmd.exe"],
            "attack_class": "cmdi",
            "cvss_score": 9.8,
        }
        rules = gen.generate_rules_from_cve(cve)
        assert rules[0]["severity"] == "critical"

    def test_no_patterns_returns_elevated_inspection_for_critical(self, gen):
        cve = {
            "cve_id": "CVE-2024-0005",
            "http_patterns": [],
            "attack_class": "rce",
            "cvss_score": 9.5,
        }
        rules = gen.generate_rules_from_cve(cve)
        assert len(rules) == 1

    def test_no_patterns_low_cvss_returns_empty(self, gen):
        cve = {
            "cve_id": "CVE-2024-0006",
            "http_patterns": [],
            "attack_class": "info_disclosure",
            "cvss_score": 3.1,
        }
        rules = gen.generate_rules_from_cve(cve)
        assert rules == []
