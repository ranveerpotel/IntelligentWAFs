'use strict';

const axios = require('axios');
const config = require('../config');
const logger = require('../utils/logger');
const { mlServiceErrors } = require('../utils/metrics');

const http = axios.create({
  baseURL: config.services.mlUrl,
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
});

/**
 * Calls the ML service Logical Detection Engine.
 * Returns risk score and attack classification, or null on failure.
 */
async function detectRequest({ requestId, method, uri, headers, bodyB64, clientFeatures }) {
  try {
    const { data } = await http.post('/v1/detect', {
      request_id: requestId,
      method,
      uri,
      headers,
      body_b64: bodyB64,
      client_features: clientFeatures,
    });
    return data;
  } catch (err) {
    const reason = err.code === 'ECONNABORTED' ? 'timeout' : err.code || 'unknown';
    mlServiceErrors.inc({ reason });
    logger.warn('ML detect call failed', { requestId, reason, message: err.message });
    return null;
  }
}

/**
 * Calls the ML bot scoring endpoint for session-level bot probability.
 */
async function getBotScore({ sessionId, requestSequence, fingerprintHash }) {
  try {
    const { data } = await http.post('/v1/bot-score', {
      session_id: sessionId,
      request_sequence: requestSequence,
      fingerprint_hash: fingerprintHash,
    });
    return data;
  } catch (err) {
    const reason = err.code === 'ECONNABORTED' ? 'timeout' : err.code || 'unknown';
    mlServiceErrors.inc({ reason });
    logger.warn('ML bot-score call failed', { sessionId, reason });
    return null;
  }
}

async function healthCheck() {
  try {
    const { data } = await http.get('/health', { timeout: 3000 });
    return data;
  } catch {
    return { status: 'unavailable' };
  }
}

module.exports = { detectRequest, getBotScore, healthCheck };
