"""HTTP request feature extraction pipeline for the WAAP ML service."""

import base64
import math
import re
from typing import Any
from urllib.parse import urlparse, parse_qs

# Lexical pattern libraries (mirrors proxy-side fast scoring for consistency)
SQLI_PATTERNS = [
    re.compile(r'\b(select|union|insert|update|delete|drop|alter|create|exec|execute|xp_)\b', re.I),
    re.compile(r"('|(--|#|/\*|\*/))", re.I),
    re.compile(r'\bor\b.+?=.+?', re.I),
    re.compile(r'(sleep\s*\(|benchmark\s*\(|waitfor\s+delay)', re.I),
]

XSS_PATTERNS = [
    re.compile(r'<script[\s>]', re.I),
    re.compile(r'javascript\s*:', re.I),
    re.compile(r'on\w+\s*=\s*["\']', re.I),
    re.compile(r'<(iframe|object|embed|svg|img)[^>]*>', re.I),
    re.compile(r'expression\s*\(', re.I),
]

CMDI_PATTERNS = [
    re.compile(r'[;&|`$(){}[\]]'),
    re.compile(r'\b(cat|ls|id|whoami|wget|curl|chmod|bash|sh|python|perl|nc|netcat)\b', re.I),
    re.compile(r'\.\./'),
]

PATH_TRAVERSAL_PATTERNS = [
    re.compile(r'\.\.[/\\]'),
    re.compile(r'%2e%2e[%2f%5c]', re.I),
]

XXE_PATTERNS = [
    re.compile(r'<!ENTITY', re.I),
    re.compile(r'SYSTEM\s+["\']', re.I),
    re.compile(r'<!DOCTYPE[^>]+\['),
]


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _pattern_score(text: str, patterns: list[re.Pattern]) -> float:
    if not text:
        return 0.0
    hits = sum(1 for p in patterns if p.search(text))
    return min(hits / len(patterns), 1.0)


def _encoding_depth(text: str) -> int:
    depth = 0
    t = text
    for _ in range(6):
        if not re.search(r'%[0-9a-fA-F]{2}', t):
            break
        try:
            from urllib.parse import unquote
            t = unquote(t)
            depth += 1
        except Exception:
            break
    return depth


def extract_features(
    method: str,
    uri: str,
    headers: dict[str, str],
    body_b64: str,
    client_features: dict[str, Any],
) -> list[float]:
    """Returns the 42-element feature vector described in the technical design."""
    body = base64.b64decode(body_b64).decode('utf-8', errors='replace') if body_b64 else ''
    parsed = urlparse(uri)
    params = parse_qs(parsed.query)
    path_depth = len([p for p in parsed.path.split('/') if p])
    param_count = len(params)
    param_lengths = [len(v[0]) for v in params.values() if v]
    param_avg = sum(param_lengths) / len(param_lengths) if param_lengths else 0
    param_max = max(param_lengths) if param_lengths else 0

    inspect_text = f"{uri} {' '.join(f'{k}={v[0]}' for k, v in params.items())} {body}"

    unusual_header_names = {'x-forwarded-for', 'x-real-ip', 'x-original-url', 'x-rewrite-url'}
    has_unusual = 1.0 if any(h in headers for h in unusual_header_names) else 0.0
    origin = headers.get('origin', '')
    host = headers.get('host', '')
    try:
        host_matches_origin = 1.0 if not origin or urlparse(origin).netloc == host else 0.0
    except Exception:
        host_matches_origin = 0.5

    content_length = int(headers.get('content-length', 0))
    expected_len = len(body.encode('utf-8'))
    cl_anomaly = abs(content_length - expected_len) / max(content_length, 1) if content_length else 0.0

    cf = client_features or {}
    session_age = float(cf.get('session_age_s', 0))
    req_count = float(cf.get('request_count', 0))
    error_rate = float(cf.get('error_rate', 0))
    rate_1m = float(cf.get('request_rate_1m', 0))
    geo_risk = float(cf.get('geo_risk_score', 0))
    asn_rep = float(cf.get('asn_reputation', 0))
    is_tor = float(cf.get('is_tor_exit', 0))
    inter_req_std = float(cf.get('inter_request_std', 0))
    req_burst = float(cf.get('request_burst', 0))
    auth_fail_rate = float(cf.get('auth_failure_rate', 0))
    bot_score = float(cf.get('bot_score', 0))

    # HTTP version numeric
    http_ver = 2.0 if headers.get(':method') else 1.1

    return [
        # 1–3: URI structural
        float(len(uri)),
        _entropy(uri),
        float(path_depth),
        # 4–6: Query parameters
        float(param_count),
        param_avg,
        float(param_max),
        # 7–9: Body
        float(len(body)),
        _entropy(body),
        1.0 if headers.get('content-type') else 0.0,
        # 10–12: Headers
        float(len(headers)),
        has_unusual,
        host_matches_origin,
        # 13–18: Attack pattern scores
        _pattern_score(inspect_text, SQLI_PATTERNS),
        _pattern_score(inspect_text, XSS_PATTERNS),
        _pattern_score(inspect_text, CMDI_PATTERNS),
        _pattern_score(inspect_text, PATH_TRAVERSAL_PATTERNS),
        _pattern_score(inspect_text, XXE_PATTERNS),
        float(_encoding_depth(uri + body)),
        # 19–24: Client behavioral rates
        rate_1m,
        float(cf.get('request_rate_5m', 0)),
        float(cf.get('request_rate_15m', 0)),
        float(cf.get('unique_endpoints_1h', 0)),
        float(cf.get('param_variation_score', 0)),
        float(cf.get('method_distribution', 0)),
        # 25–27: Session context
        session_age,
        req_count,
        error_rate,
        # 28–30: Network reputation
        geo_risk,
        asn_rep,
        is_tor,
        # 31–33: Protocol properties
        http_ver,
        float(cf.get('tls_version_numeric', 0)),
        float(cf.get('cipher_strength', 0)),
        # 34–36: Timing
        float(cf.get('time_since_last_request', 0)),
        inter_req_std,
        req_burst,
        # 37–39: Historical signals
        float(cf.get('response_code_diversity_1h', 0)),
        auth_fail_rate,
        bot_score,
        # 40–42: Header semantics
        cl_anomaly,
        _entropy(headers.get('accept', '')),
        float(cf.get('referer_consistency', 1.0)),
    ]
