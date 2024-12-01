'use strict';

const redis = require('./redis');
const logger = require('./logger');
const { shadowTestResults } = require('./metrics');

const SHADOW_EVENT_CHANNEL = 'shadow:events';
const SHADOW_WINDOW_SECS = 3600; // 1-hour evaluation window
const PROMOTION_MIN_REQUESTS = 1000;
const PROMOTION_MIN_TPR = 0.90;
const PROMOTION_MAX_FPR = 0.05;

/**
 * Evaluates a candidate rule against a shadow event.
 * A shadow event is a {requestId, decision, score, attackClass, path, method, ts}
 * published by the proxy's request inspector.
 */
async function evaluateShadowEvent(ruleId, event, redisClient) {
  const rule = await redisClient.hgetall(`rule:${ruleId}`);
  if (!rule || !rule.pattern) return;

  let ruleMatches = false;
  try {
    const regex = new RegExp(rule.pattern, 'i');
    ruleMatches = regex.test(event.path + ' ' + (event.body || ''));
  } catch { return; }

  // Ground truth: proxy's final decision is our pseudo-label
  const proxyBlocked = event.decision === 'block';
  const windowKey = `shadow_stats:${ruleId}:${Math.floor(event.ts / (SHADOW_WINDOW_SECS * 1000))}`;

  if (ruleMatches && proxyBlocked) {
    await redisClient.hincrby(windowKey, 'tp', 1);
    shadowTestResults.inc({ rule_id: ruleId, result: 'tp' });
  } else if (ruleMatches && !proxyBlocked) {
    await redisClient.hincrby(windowKey, 'fp', 1);
    shadowTestResults.inc({ rule_id: ruleId, result: 'fp' });
  } else if (!ruleMatches && proxyBlocked) {
    await redisClient.hincrby(windowKey, 'fn', 1);
    shadowTestResults.inc({ rule_id: ruleId, result: 'fn' });
  } else {
    await redisClient.hincrby(windowKey, 'tn', 1);
  }
  await redisClient.expire(windowKey, SHADOW_WINDOW_SECS * 2);
}

async function getShadowStats(ruleId, redisClient) {
  const windowKey = `shadow_stats:${ruleId}:${Math.floor(Date.now() / (SHADOW_WINDOW_SECS * 1000))}`;
  const stats = await redisClient.hgetall(windowKey);
  if (!stats) return null;

  const tp = parseInt(stats.tp || 0, 10);
  const fp = parseInt(stats.fp || 0, 10);
  const fn = parseInt(stats.fn || 0, 10);
  const tn = parseInt(stats.tn || 0, 10);
  const total = tp + fp + fn + tn;

  const tpr = (tp + fn) > 0 ? tp / (tp + fn) : 0;
  const fpr = (fp + tn) > 0 ? fp / (fp + tn) : 0;
  const precision = (tp + fp) > 0 ? tp / (tp + fp) : 0;
  const f1 = (precision + tpr) > 0 ? 2 * precision * tpr / (precision + tpr) : 0;

  return { ruleId, tp, fp, fn, tn, total, tpr, fpr, precision, f1 };
}

async function evaluatePromotion(ruleId, redisClient) {
  const stats = await getShadowStats(ruleId, redisClient);
  if (!stats) return { eligible: false, reason: 'no_data' };

  if (stats.total < PROMOTION_MIN_REQUESTS) {
    return { eligible: false, reason: `insufficient_data (${stats.total}/${PROMOTION_MIN_REQUESTS})` };
  }
  if (stats.tpr < PROMOTION_MIN_TPR) {
    return { eligible: false, reason: `tpr_below_threshold (${stats.tpr.toFixed(3)} < ${PROMOTION_MIN_TPR})` };
  }
  if (stats.fpr > PROMOTION_MAX_FPR) {
    return { eligible: false, reason: `fpr_above_threshold (${stats.fpr.toFixed(3)} > ${PROMOTION_MAX_FPR})` };
  }

  return { eligible: true, stats };
}

/**
 * Subscribes to the shadow:events Redis pub/sub channel and
 * evaluates all shadow-mode rules against each event.
 */
async function startShadowSubscriber(redisClient, subscriberClient) {
  await subscriberClient.subscribe(SHADOW_EVENT_CHANNEL);
  logger.info('Shadow mode subscriber started');

  subscriberClient.on('message', async (channel, message) => {
    if (channel !== SHADOW_EVENT_CHANNEL) return;
    try {
      const event = JSON.parse(message);
      const shadowRules = await redisClient.smembers('rules:shadow');
      await Promise.all(shadowRules.map((ruleId) => evaluateShadowEvent(ruleId, event, redisClient)));
    } catch (err) {
      logger.error('Shadow event processing error', { err: err.message });
    }
  });
}

module.exports = { startShadowSubscriber, getShadowStats, evaluatePromotion };
