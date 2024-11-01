"""
Automated WAF rule generation from CVE data.
Translates HTTP-observable exploitation characteristics into WAF rule definitions.
"""

import hashlib
import logging
import time
from typing import Optional

logger = logging.getLogger(__name__)

# Rule severity based on CVSS score
def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return 'critical'
    if score >= 7.0:
        return 'high'
    if score >= 4.0:
        return 'medium'
    return 'low'


def _rule_id_from_cve(cve_id: str, pattern_idx: int) -> str:
    digest = hashlib.md5(f"{cve_id}:{pattern_idx}".encode()).hexdigest()[:8]
    return f"auto_{cve_id.replace('-', '_')}_{digest}"


class WAFRuleGenerator:
    """
    Generates WAF rules from parsed CVE data.

    Output format is compatible with:
    - Internal proxy rule format (stored in Redis)
    - ModSecurity SecRule syntax (for external WAF export)
    """

    def generate_rules_from_cve(self, cve: dict) -> list[dict]:
        """
        Generates one or more WAF rules from a parsed CVE record.
        Returns list of rule dicts ready for storage.
        """
        rules = []
        cve_id = cve.get('cve_id', 'UNKNOWN')
        patterns = cve.get('http_patterns', [])
        attack_class = cve.get('attack_class', 'anomaly')
        cvss_score = cve.get('cvss_score', 0)
        severity = _severity_from_cvss(cvss_score)

        if not patterns:
            # No HTTP-observable pattern extracted — create generic anomaly elevation rule
            if cvss_score >= 9.0:
                rules.append(self._make_elevated_inspection_rule(cve))
            return rules

        for idx, pattern in enumerate(patterns):
            rule_id = _rule_id_from_cve(cve_id, idx)
            rule = {
                'id': rule_id,
                'name': f"Auto-generated rule for {cve_id} ({attack_class})",
                'cve_id': cve_id,
                'pattern': pattern,
                'attack_class': attack_class,
                'severity': severity,
                'cvss_score': cvss_score,
                'status': 'shadow',  # Always start in shadow mode
                'auto_generated': True,
                'created_at': int(time.time()),
                'description': cve.get('description', '')[:200],
                'modsecurity_rule': self._to_modsecurity(rule_id, pattern, attack_class, cvss_score),
            }
            rules.append(rule)
            logger.info(f"Generated rule {rule_id} for {cve_id} (CVSS {cvss_score}, {severity})")

        return rules

    def _make_elevated_inspection_rule(self, cve: dict) -> dict:
        """
        For critical CVEs with no extractable HTTP pattern, creates a rule that
        elevates ML inspection sensitivity rather than pattern-matching.
        """
        cve_id = cve.get('cve_id', 'UNKNOWN')
        rule_id = _rule_id_from_cve(cve_id, 0)
        return {
            'id': rule_id,
            'name': f"Elevated inspection: {cve_id}",
            'cve_id': cve_id,
            'pattern': None,
            'rule_type': 'elevated_inspection',
            'attack_class': cve.get('attack_class', 'anomaly'),
            'severity': 'critical',
            'cvss_score': cve.get('cvss_score', 0),
            'status': 'shadow',
            'auto_generated': True,
            'created_at': int(time.time()),
        }

    def _to_modsecurity(self, rule_id: str, pattern: str, attack_class: str, cvss_score: float) -> str:
        """Generates a ModSecurity SecRule compatible string."""
        action = 'block' if cvss_score >= 9.0 else 'log,pass'
        targets = 'REQUEST_URI|REQUEST_BODY|REQUEST_HEADERS|ARGS'
        msg = f"WAAP Auto-Rule: {attack_class} ({rule_id})"
        return (
            f'SecRule {targets} "@rx {pattern}" '
            f'"id:{abs(hash(rule_id)) % 1000000 + 9000000},'
            f'phase:2,{action},msg:\'{msg}\',tag:\'{attack_class}\'"'
        )

    def promote_rule(self, rule: dict) -> dict:
        """Marks a rule as active (post shadow-mode validation)."""
        return {**rule, 'status': 'active', 'promoted_at': int(time.time())}
