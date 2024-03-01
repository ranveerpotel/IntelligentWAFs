'use strict';

const { v4: uuidv4 } = require('uuid');
const mlClient = require('../services/mlClient');
const tiClient = require('../services/threatIntelClient');
const redis = require('../services/redis');
const { extractFeatures } = require('../utils/featureExtractor');
const config = require('../config');
const logger = require('../utils/logger');
const { requestsTotal, inspectionDuration, riskScoreDistribution } = require('../utils/metrics');

// Fast rule-based pre-filter scoring (Tier 1–3) before ML call
function computeFastRiskScore(features, riskFactors = []) {
  let score = 0;
  let maxFactor = 0;

  // Attack pattern fast scores
  const patternScore = Math.max(
    features.sqli_keyword_score,
    features.xss_pattern_score,
    features.cmdi_pattern_score,
    features.path_traversal_score,
    features.xxe_indicator_score
  );
  score = Math.max(score, patternScore);

  // Encoding evasion indicator
  if (features.encoding_depth >= 3) score = Math.max(score, 0.5);

  // Rate anomaly
  if (features.request_rate_1m > 100) score = Math.max(score, 0.6);
  if (features.request_rate_1m > 300) score = Math.max(score, 0.85);

  // Bot score carry-over
  if (features.bot_score > 0.8) score = Math.max(score, 0.7);

  // Risk factors from upstream middleware
  for (const rf of riskFactors) {
    score = Math.max(score, rf.score * 0.8); // discount to avoid double-counting
    maxFactor = Math.max(maxFactor, rf.score);
  }

  // Baseline anomaly amplifier
  if (features.session_error_rate > 0.5) score = Math.max(score, 0.4);

  return Math.min(score, 1);
}

async function checkIPReputation(clientId, redisClient) {
  // Check Redis cache first
  const cached = await redisClient.hgetall(`reputation:${clientId}`).catch(() => null);
  if (cached?.score !== undefined) {
    return { score: parseFloat(cached.score), source: cached.source };
  }

  // Cache miss: fetch from TI service
  const rep = await tiClient.getIPReputation(clientId);
  if (rep) {
    const ttl = 3600;
    await redisClient.hmset(`reputation:${clientId}`, rep).catch(() => {});
    await redisClient.expire(`reputation:${clientId}`, ttl).catch(() => {});
    return rep;
  }
  return { score: 0, source: 'none' };
}

async function checkActiveRules(req, redisClient) {
  const ruleIds = await redisClient.smembers('rules:active').catch(() => []);
  if (!ruleIds.length) return { matched: false };

  for (const ruleId of ruleIds) {
    const rule = await redisClient.hgetall(`rule:${ruleId}`).catch(() => null);
    if (!rule || !rule.pattern) continue;

    try {
      const regex = new RegExp(rule.pattern, 'i');
      const target = req.url + ' ' + (req.rawBody || '');
      if (regex.test(target)) {
        logger.warn('WAF rule matched', { ruleId, ruleName: rule.name, path: req.path });
        await redisClient.hincrby(`rule_stats:${ruleId}`, 'daily_triggers', 1).catch(() => {});
        return { matched: true, ruleId, ruleName: rule.name, severity: rule.severity };
      }
    } catch { /* invalid regex in rule — skip */ }
  }
  return { matched: false };
}

module.exports = function requestInspectMiddleware() {
  return async function requestInspect(req, res, next) {
    const start = Date.now();
    const requestId = uuidv4();
    req.waap = req.waap || {};
    req.waap.requestId = requestId;

    const redisClient = redis.getClient();
    const clientId = req.waap.clientId || req.socket?.remoteAddress || 'unknown';
    const sessionState = req.waap.sessionState || {};
    const riskFactors = req.waap.riskFactors || [];

    // IP reputation check (from TI cache)
    const reputation = await checkIPReputation(clientId, redisClient);
    const ipRiskScore = reputation.score || 0;

    if (ipRiskScore > 0.9) {
      logger.warn('Blocking known-malicious IP', { clientId, source: reputation.source });
      requestsTotal.inc({ method: req.method, decision: 'block', attack_class: 'known_bad_ip' });
      return res.status(403).json({ error: 'forbidden', request_id: requestId });
    }

    // Active WAF rule matching
    const ruleCheck = await checkActiveRules(req, redisClient);
    if (ruleCheck.matched) {
      riskFactors.push({ factor: 'rule_match', ruleId: ruleCheck.ruleId, score: 0.9 });
    }

    // Feature extraction
    const clientMeta = {
      geoRiskScore: ipRiskScore,
      isTorExit: reputation.tags?.includes('tor'),
      tlsVersion: req.socket?.getProtocol ? 1 : 0,
    };
    const features = extractFeatures(req, sessionState, clientMeta);
    features.bot_score = req.waap.botScore || 0;

    // Fast pre-filter (no ML call)
    const fastScore = computeFastRiskScore(features, riskFactors);
    const tier1to3Ms = Date.now() - start;
    inspectionDuration.observe({ tier: '1-3' }, tier1to3Ms);

    // Only call ML service if fast score exceeds threshold
    let finalScore = fastScore;
    let attackClass = 'unknown';
    let shapFeatures = null;

    if (fastScore >= config.thresholds.mlInspect) {
      const bodyB64 = req.rawBody
        ? Buffer.from(req.rawBody).toString('base64')
        : '';

      const mlResult = await mlClient.detectRequest({
        requestId,
        method: req.method,
        uri: req.url,
        headers: req.headers,
        bodyB64,
        clientFeatures: {
          ip: clientId,
          session_id: sessionState.sessionId,
          request_rate_1m: sessionState.requestRate1m || 0,
          session_age_s: sessionState.sessionAgeSecs || 0,
          geo_risk_score: clientMeta.geoRiskScore,
        },
      });

      const mlMs = Date.now() - start - tier1to3Ms;
      inspectionDuration.observe({ tier: 'ml' }, mlMs);

      if (mlResult) {
        // Ensemble: 45% fast rules + 55% ML (as per paper)
        finalScore = 0.45 * fastScore + 0.55 * mlResult.risk_score;
        attackClass = mlResult.attack_class || 'unknown';
        shapFeatures = mlResult.shap_features;
      }
    }

    finalScore = Math.min(finalScore, 1);
    riskScoreDistribution.observe(finalScore);

    req.waap.riskScore = finalScore;
    req.waap.attackClass = attackClass;
    req.waap.features = features;

    // ── Policy Decision ────────────────────────────────────────────────────
    if (finalScore >= config.thresholds.block || ruleCheck.matched && ruleCheck.severity === 'critical') {
      logger.warn('Request blocked by WAF', {
        requestId,
        clientId,
        path: req.path,
        method: req.method,
        riskScore: finalScore.toFixed(3),
        attackClass,
        ruleId: ruleCheck.ruleId,
      });

      if (shapFeatures) {
        logger.info('SHAP attribution for block', { requestId, shapFeatures: shapFeatures.slice(0, 5) });
      }

      requestsTotal.inc({ method: req.method, decision: 'block', attack_class: attackClass });

      // Contribute to shadow mode evaluation
      redisClient.publish('shadow:events', JSON.stringify({
        requestId,
        decision: 'block',
        score: finalScore,
        attackClass,
        path: req.path,
        method: req.method,
        ts: Date.now(),
      })).catch(() => {});

      return res.status(403).json({
        error: 'request_blocked',
        request_id: requestId,
        // Do not expose risk score or attack class to clients in production
        ...(config.nodeEnv === 'development' && { debug: { riskScore: finalScore, attackClass } }),
      });
    }

    requestsTotal.inc({ method: req.method, decision: 'allow', attack_class: attackClass });

    const totalMs = Date.now() - start;
    inspectionDuration.observe({ tier: 'total' }, totalMs);
    res.setHeader('X-Request-ID', requestId);

    next();
  };
};
