'use strict';

const crypto = require('crypto');
const redis = require('../services/redis');
const config = require('../config');
const logger = require('./logger');

const NONCE_PREFIX = 'nonce:';
const TIMESTAMP_PREFIX = 'ts:';

/**
 * Validates X-Request-Timestamp and X-Request-Nonce headers.
 * Returns { valid: bool, reason: string }.
 */
async function validateReplayPrevention(headers) {
  const timestamp = headers['x-request-timestamp'];
  const nonce = headers['x-request-nonce'];

  if (!timestamp || !nonce) {
    return { valid: false, reason: 'missing_replay_headers' };
  }

  // Timestamp validity window
  const requestTime = new Date(timestamp);
  if (isNaN(requestTime.getTime())) {
    return { valid: false, reason: 'invalid_timestamp_format' };
  }

  const nowMs = Date.now();
  const windowMs = config.replay.windowSecs * 1000;
  const diffMs = Math.abs(nowMs - requestTime.getTime());

  if (diffMs > windowMs) {
    return { valid: false, reason: 'timestamp_outside_window' };
  }

  // Nonce uniqueness check
  const nonceKey = `${NONCE_PREFIX}${nonce}`;
  const client = redis.getClient();

  // SETNX + EXPIRE is not atomic across calls; use SET NX PX for atomicity
  const set = await client.set(nonceKey, '1', 'NX', 'PX', windowMs);
  if (set === null) {
    // Key already existed — replay detected
    logger.warn('Replay attack detected', { nonce, timestamp });
    return { valid: false, reason: 'replay_detected' };
  }

  return { valid: true };
}

/**
 * Validates HMAC-SHA256 request signature when HMAC is enabled.
 * Signature covers: method + url + timestamp + nonce + body_sha256.
 */
function validateHMAC(req, secret) {
  const signature = req.headers['x-request-signature'];
  if (!signature) return { valid: false, reason: 'missing_signature' };

  const [algorithm, providedHex] = signature.split('=');
  if (algorithm !== 'hmac-sha256' || !providedHex) {
    return { valid: false, reason: 'invalid_signature_format' };
  }

  const method = req.method.toUpperCase();
  const url = req.url;
  const timestamp = req.headers['x-request-timestamp'];
  const nonce = req.headers['x-request-nonce'];
  const bodyRaw = req.rawBody || '';
  const bodySha256 = crypto.createHash('sha256').update(bodyRaw).digest('hex');

  const signingString = `${method}\n${url}\n${timestamp}\n${nonce}\n${bodySha256}`;
  const expectedHex = crypto
    .createHmac('sha256', secret)
    .update(signingString)
    .digest('hex');

  // Constant-time comparison
  const valid = crypto.timingSafeEqual(
    Buffer.from(providedHex, 'hex'),
    Buffer.from(expectedHex, 'hex')
  );

  return valid ? { valid: true } : { valid: false, reason: 'signature_mismatch' };
}

module.exports = { validateReplayPrevention, validateHMAC };
