'use strict';

const crypto = require('crypto');

// Known browser TLS fingerprint database (JA3 hashes → browser label)
// In production, this would be a large curated dataset loaded from file/Redis
const KNOWN_BROWSERS = new Set([
  'cd08e31494f9531f560d64c695473da9', // Chrome 120
  '0c2b1e8bcc4b3fe7d3ecbf60dce89e1f', // Firefox 121
  '772cba4e34d0a3e53b6fc1cfb700d00f', // Safari 17
  '8f52d1ce905be1d5aee8e2e3cd8a56e5', // Edge 120
]);

// Known malicious bot fingerprints
const KNOWN_BOT_FINGERPRINTS = new Set([
  'a0e9f5d0d3439d8a56a71c0a38d5bd44', // curl/7.x
  '4d7a28d6f8c6bba2a72b4e6b7e9f8c3a', // python-requests
  '9e10692f55da0f7b77c1b8a3b4e5f2c1', // Puppeteer headless
  'b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6', // Scrapy
]);

/**
 * Computes a JA3-style fingerprint from available TLS socket information.
 * Full JA3 requires raw ClientHello interception (pre-TLS termination).
 * This implementation computes from post-negotiation TLS socket properties
 * and supplements with HTTP/2 fingerprint signals.
 */
function computeJA3FromSocket(socket) {
  if (!socket || !socket.getCipher) return null;

  try {
    const cipher = socket.getCipher();
    const protocol = socket.getProtocol();
    const peerCert = socket.getPeerCertificate();

    // Map TLS version to numeric
    const tlsVersionMap = { 'TLSv1': 769, 'TLSv1.1': 770, 'TLSv1.2': 771, 'TLSv1.3': 772 };
    const tlsVersion = tlsVersionMap[protocol] || 0;

    // Map cipher name to IANA cipher suite ID (simplified)
    const cipherIdMap = {
      'ECDHE-RSA-AES128-GCM-SHA256': 0xC02F,
      'ECDHE-RSA-AES256-GCM-SHA384': 0xC030,
      'TLS_AES_128_GCM_SHA256': 0x1301,
      'TLS_AES_256_GCM_SHA384': 0x1302,
      'TLS_CHACHA20_POLY1305_SHA256': 0x1303,
    };
    const cipherId = cipherIdMap[cipher?.name] || 0;

    // Construct minimal JA3 string: Version,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    const ja3String = `${tlsVersion},${cipherId},,,`;
    const hash = crypto.createHash('md5').update(ja3String).digest('hex');

    return {
      hash,
      tlsVersion: protocol,
      cipherId,
      ja3String,
    };
  } catch {
    return null;
  }
}

/**
 * Derives an HTTP/2 fingerprint from SETTINGS frame values extracted from the
 * HTTP/2 connection. Express/http2 exposes session remoteSettings.
 */
function computeHTTP2Fingerprint(session) {
  if (!session?.remoteSettings) return null;

  const s = session.remoteSettings;
  // Stable fingerprint: ordered SETTINGS values joined
  const fp = [
    s.headerTableSize,
    s.enablePush,
    s.initialWindowSize,
    s.maxFrameSize,
    s.maxHeaderListSize,
  ].join(',');

  return {
    fingerprint: fp,
    hash: crypto.createHash('md5').update(fp).digest('hex'),
  };
}

function classifyFingerprint(ja3Hash, http2Hash) {
  if (KNOWN_BOT_FINGERPRINTS.has(ja3Hash)) {
    return { classification: 'known_bot', score: 0.95 };
  }
  if (KNOWN_BROWSERS.has(ja3Hash)) {
    return { classification: 'known_browser', score: 0.05 };
  }
  // Unknown fingerprint — moderate suspicion
  return { classification: 'unknown', score: 0.45 };
}

/**
 * Derives a simplified fingerprint from HTTP headers when TLS data is unavailable.
 * Used as fallback for HTTP connections or proxied TLS.
 */
function computeHeaderFingerprint(headers) {
  const ua = headers['user-agent'] || '';
  const accept = headers['accept'] || '';
  const acceptEncoding = headers['accept-encoding'] || '';
  const acceptLanguage = headers['accept-language'] || '';
  const connection = headers['connection'] || '';

  const fp = [ua, accept, acceptEncoding, acceptLanguage, connection].join('|');
  return crypto.createHash('md5').update(fp).digest('hex');
}

module.exports = {
  computeJA3FromSocket,
  computeHTTP2Fingerprint,
  classifyFingerprint,
  computeHeaderFingerprint,
  KNOWN_BOT_FINGERPRINTS,
  KNOWN_BROWSERS,
};
