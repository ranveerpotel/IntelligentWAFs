'use strict';

const SQLI_PATTERNS = [
  /(\b(select|union|insert|update|delete|drop|alter|create|exec|execute|xp_)\b)/i,
  /('|(--|#|\/\*|\*\/))/,
  /(\bor\b.+?=.+?)/i,
  /(sleep\s*\(|benchmark\s*\(|waitfor\s+delay)/i,
];

const XSS_PATTERNS = [
  /<script[\s>]/i,
  /javascript\s*:/i,
  /on\w+\s*=\s*["']/i,
  /<(iframe|object|embed|svg|img)[^>]*>/i,
  /expression\s*\(/i,
];

const CMDI_PATTERNS = [
  /[;&|`$(){}[\]]/,
  /\b(cat|ls|id|whoami|wget|curl|chmod|bash|sh|python|perl|ruby|nc|netcat)\b/i,
  /\.\.\//,
];

const PATH_TRAVERSAL_PATTERNS = [
  /\.\.[\/\\]/,
  /%2e%2e[%2f%5c]/i,
  /\.\.[%c0%af%5c%2f]/i,
];

const XXE_PATTERNS = [
  /<!ENTITY/i,
  /SYSTEM\s+["']/i,
  /<!DOCTYPE[^>]+\[/i,
];

function entropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let e = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    e -= p * Math.log2(p);
  }
  return e;
}

function patternScore(text, patterns) {
  if (!text) return 0;
  let score = 0;
  for (const pat of patterns) {
    if (pat.test(text)) score += 1 / patterns.length;
  }
  return Math.min(score, 1);
}

function encodingDepth(text) {
  if (!text) return 0;
  let depth = 0;
  let t = text;
  while (/%[0-9a-fA-F]{2}/.test(t)) {
    t = decodeURIComponent(t.replace(/\+/g, ' '));
    depth++;
    if (depth > 5) break;
  }
  return depth;
}

function extractFeatures(req, sessionState = {}, clientMeta = {}) {
  const uri = req.url || '/';
  const method = req.method || 'GET';
  const headers = req.headers || {};
  const body = req.body || '';
  const bodyStr = typeof body === 'string' ? body : JSON.stringify(body);

  const urlObj = (() => { try { return new URL(uri, 'http://x'); } catch { return null; } })();
  const params = urlObj ? [...urlObj.searchParams.entries()] : [];
  const pathDepth = (urlObj?.pathname?.split('/').length || 1) - 1;
  const paramCount = params.length;
  const paramLengths = params.map(([, v]) => v.length);
  const paramAvgLen = paramLengths.length ? paramLengths.reduce((a, b) => a + b, 0) / paramLengths.length : 0;
  const paramMaxLen = paramLengths.length ? Math.max(...paramLengths) : 0;

  const fullUri = uri + (bodyStr || '');
  const paramStr = params.map(([k, v]) => `${k}=${v}`).join('&');
  const inspectText = `${uri} ${paramStr} ${bodyStr}`;

  const unusualHeaderNames = ['x-forwarded-for', 'x-real-ip', 'x-original-url', 'x-rewrite-url'];
  const hasUnusualHeaders = unusualHeaderNames.some(h => headers[h] !== undefined) ? 1 : 0;
  const hostMatchesOrigin = headers['origin']
    ? (headers['host'] === new URL(headers['origin']).host ? 1 : 0)
    : 1;

  const contentLength = parseInt(headers['content-length'] || '0', 10);
  const expectedContentLength = Buffer.byteLength(bodyStr, 'utf8');
  const contentLengthAnomaly = contentLength > 0
    ? Math.abs(contentLength - expectedContentLength) / Math.max(contentLength, 1)
    : 0;

  const acceptHeader = headers['accept'] || '';
  const referer = headers['referer'] || '';

  return {
    uri_length: uri.length,
    uri_entropy: entropy(uri),
    uri_depth: pathDepth,
    param_count: paramCount,
    param_avg_length: paramAvgLen,
    param_max_length: paramMaxLen,
    body_length: bodyStr.length,
    body_entropy: entropy(bodyStr),
    body_content_type_match: headers['content-type'] ? 1 : 0,
    header_count: Object.keys(headers).length,
    has_unusual_headers: hasUnusualHeaders,
    host_matches_origin: hostMatchesOrigin,
    sqli_keyword_score: patternScore(inspectText, SQLI_PATTERNS),
    xss_pattern_score: patternScore(inspectText, XSS_PATTERNS),
    cmdi_pattern_score: patternScore(inspectText, CMDI_PATTERNS),
    path_traversal_score: patternScore(inspectText, PATH_TRAVERSAL_PATTERNS),
    xxe_indicator_score: patternScore(inspectText, XXE_PATTERNS),
    encoding_depth: encodingDepth(fullUri),
    request_rate_1m: sessionState.requestRate1m || 0,
    request_rate_5m: sessionState.requestRate5m || 0,
    request_rate_15m: sessionState.requestRate15m || 0,
    unique_endpoints_1h: sessionState.uniqueEndpoints1h || 0,
    param_variation_score: sessionState.paramVariationScore || 0,
    method_distribution: sessionState.methodDistribution || 0,
    session_age_s: sessionState.sessionAgeSecs || 0,
    requests_in_session: sessionState.requestCount || 0,
    session_error_rate: sessionState.errorRate || 0,
    geo_risk_score: clientMeta.geoRiskScore || 0,
    asn_reputation: clientMeta.asnReputation || 0,
    is_tor_exit: clientMeta.isTorExit ? 1 : 0,
    http_version: req.httpVersion === '2.0' ? 2 : req.httpVersion === '1.1' ? 1.1 : 1,
    tls_version_numeric: clientMeta.tlsVersion || 0,
    cipher_strength: clientMeta.cipherStrength || 0,
    time_since_last_request: sessionState.timeSinceLastRequest || 0,
    inter_request_std: sessionState.interRequestStd || 0,
    request_burst: sessionState.requestBurst || 0,
    response_code_diversity_1h: sessionState.responseCodeDiversity || 0,
    auth_failure_rate: sessionState.authFailureRate || 0,
    bot_score: 0, // filled in after bot scoring pass
    content_length_anomaly: contentLengthAnomaly,
    accept_entropy: entropy(acceptHeader),
    referer_consistency: referer ? (sessionState.lastRefererHost === new URL(referer, 'http://x').hostname ? 1 : 0.5) : 1,
  };
}

module.exports = { extractFeatures, patternScore, entropy };
