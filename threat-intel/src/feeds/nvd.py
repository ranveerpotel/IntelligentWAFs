"""
NIST NVD CVE feed ingestion.
Polls the NVD REST API v2 for recent CVEs and maps them to WAF-observable characteristics.
"""

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import requests

logger = logging.getLogger(__name__)

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 100

# CVE descriptions frequently contain these HTTP-observable exploit markers
HTTP_OBSERVABLE_KEYWORDS = [
    'HTTP request', 'URI', 'query parameter', 'POST body', 'header',
    'path traversal', 'SQL injection', 'XSS', 'SSRF', 'XXE', 'RCE',
    'command injection', 'deserialization', 'CSRF',
]

ATTACK_CLASS_MAP = {
    'sql injection': 'sqli',
    'sql': 'sqli',
    'cross-site scripting': 'xss',
    'xss': 'xss',
    'path traversal': 'path_traversal',
    'directory traversal': 'path_traversal',
    'command injection': 'cmdi',
    'remote code execution': 'cmdi',
    'xml external entity': 'xxe',
    'xxe': 'xxe',
    'ssrf': 'ssrf',
    'server-side request forgery': 'ssrf',
}

CWE_ATTACK_CLASS_MAP = {
    'CWE-89': 'sqli',
    'CWE-79': 'xss',
    'CWE-22': 'path_traversal',
    'CWE-78': 'cmdi',
    'CWE-611': 'xxe',
    'CWE-918': 'ssrf',
    'CWE-94': 'cmdi',
    'CWE-502': 'deserialization',
}


def _infer_attack_class(description: str, cwes: list[str]) -> str:
    desc_lower = description.lower()
    for keyword, cls in ATTACK_CLASS_MAP.items():
        if keyword in desc_lower:
            return cls
    for cwe in cwes:
        if cwe in CWE_ATTACK_CLASS_MAP:
            return CWE_ATTACK_CLASS_MAP[cwe]
    return 'anomaly'


def _extract_cwes(cve_item: dict) -> list[str]:
    cwes = []
    for weakness in cve_item.get('cve', {}).get('weaknesses', []):
        for desc in weakness.get('description', []):
            if desc.get('lang') == 'en' and desc.get('value', '').startswith('CWE-'):
                cwes.append(desc['value'])
    return cwes


def _extract_cvss_score(cve_item: dict) -> float:
    metrics = cve_item.get('cve', {}).get('metrics', {})
    for key in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
        if key in metrics and metrics[key]:
            return float(metrics[key][0].get('cvssData', {}).get('baseScore', 0))
    return 0.0


def _extract_http_patterns(description: str) -> list[str]:
    """
    Heuristic extraction of HTTP-observable patterns from CVE description.
    In production, this would use an NLP model fine-tuned on CVE descriptions.
    """
    patterns = []
    desc_lower = description.lower()

    if 'sql injection' in desc_lower or "'or 1=1" in desc_lower:
        patterns.append(r"(?:'|\b(or|union|select|insert|update|delete|drop)\b)")
    if 'cross-site scripting' in desc_lower or 'xss' in desc_lower:
        patterns.append(r"<script[\s>]|javascript\s*:|on\w+\s*=")
    if 'path traversal' in desc_lower or 'directory traversal' in desc_lower:
        patterns.append(r"\.\.[/\\]|%2e%2e")
    if 'command injection' in desc_lower or 'remote code execution' in desc_lower:
        patterns.append(r"[;&|`]\s*(cat|ls|id|whoami|wget|curl|bash)")
    if 'xml external entity' in desc_lower or 'xxe' in desc_lower:
        patterns.append(r"<!ENTITY|SYSTEM\s+[\"']")

    return patterns


class NVDFeedClient:
    def __init__(self, api_key: Optional[str] = None, min_cvss: float = 7.0):
        self.api_key = api_key
        self.min_cvss = min_cvss
        self.session = requests.Session()
        if api_key:
            self.session.headers['apiKey'] = api_key
        # NVD rate limits: 5 req/30s without key, 50 req/30s with key
        self.request_delay = 0.7 if api_key else 6.5

    def _get(self, params: dict) -> dict:
        time.sleep(self.request_delay)
        resp = self.session.get(NVD_BASE_URL, params=params, timeout=30)
        resp.raise_for_status()
        return resp.json()

    def fetch_recent(self, hours_back: int = 2) -> list[dict]:
        """Fetches CVEs published or modified in the last N hours."""
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=hours_back)

        params = {
            'pubStartDate': start.strftime('%Y-%m-%dT%H:%M:%S.000'),
            'pubEndDate': end.strftime('%Y-%m-%dT%H:%M:%S.000'),
            'resultsPerPage': PAGE_SIZE,
            'startIndex': 0,
        }

        all_cves = []
        while True:
            try:
                data = self._get(params)
                vulnerabilities = data.get('vulnerabilities', [])
                all_cves.extend(vulnerabilities)

                total = data.get('totalResults', 0)
                start_idx = params['startIndex'] + PAGE_SIZE
                if start_idx >= total or not vulnerabilities:
                    break
                params['startIndex'] = start_idx
            except requests.HTTPError as e:
                logger.error(f"NVD API error: {e}")
                break

        return self._parse(all_cves)

    def _parse(self, vulnerabilities: list[dict]) -> list[dict]:
        results = []
        for item in vulnerabilities:
            cve_data = item.get('cve', {})
            cve_id = cve_data.get('id', '')
            score = _extract_cvss_score(item)

            if score < self.min_cvss:
                continue

            descriptions = cve_data.get('descriptions', [])
            description = next((d['value'] for d in descriptions if d.get('lang') == 'en'), '')

            cwes = _extract_cwes(item)
            attack_class = _infer_attack_class(description, cwes)
            patterns = _extract_http_patterns(description)

            published = cve_data.get('published', '')
            modified = cve_data.get('lastModified', '')

            results.append({
                'cve_id': cve_id,
                'cvss_score': score,
                'attack_class': attack_class,
                'description': description[:500],
                'cwes': cwes,
                'http_patterns': patterns,
                'has_http_observable': len(patterns) > 0,
                'published': published,
                'modified': modified,
            })

        logger.info(f"Parsed {len(results)} CVEs with CVSS >= {self.min_cvss}")
        return results
