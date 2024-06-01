'use strict';

const axios = require('axios');
const config = require('../config');
const logger = require('../utils/logger');

const http = axios.create({
  baseURL: config.services.threatIntelUrl,
  timeout: 5000,
  headers: { 'Content-Type': 'application/json' },
});

/**
 * Checks IP reputation from the threat intelligence cache.
 * Returns { score, tags, source } or null on miss/failure.
 */
async function getIPReputation(ip) {
  try {
    const { data } = await http.get(`/v1/ip-reputation/${encodeURIComponent(ip)}`);
    return data;
  } catch (err) {
    if (err.response?.status !== 404) {
      logger.debug('IP reputation lookup failed', { ip, message: err.message });
    }
    return null;
  }
}

/**
 * Retrieves active WAF rules from the threat intel service.
 * The proxy caches these in Redis; this is used for initial load and refresh.
 */
async function getActiveRules() {
  try {
    const { data } = await http.get('/v1/rules', { params: { active: true } });
    return data.rules || [];
  } catch (err) {
    logger.error('Failed to load active rules', { message: err.message });
    return [];
  }
}

async function healthCheck() {
  try {
    const { data } = await http.get('/health', { timeout: 2000 });
    return data;
  } catch {
    return { status: 'unavailable' };
  }
}

module.exports = { getIPReputation, getActiveRules, healthCheck };
