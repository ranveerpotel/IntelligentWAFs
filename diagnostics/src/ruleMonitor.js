'use strict';

const logger = require('./logger');

const OVERRIDE_RATE_ALERT = 0.15; // 15% override rate triggers alert
const STALE_DAYS = 90;

async function getRuleHealth(ruleId, redisClient) {
  const stats = await redisClient.hgetall(`rule_stats:${ruleId}`);
  const rule = await redisClient.hgetall(`rule:${ruleId}`);

  if (!stats || !rule) return null;

  const dailyTriggers = parseInt(stats.daily_triggers || 0, 10);
  const blockRate = parseFloat(stats.block_rate || 1);
  const overrideRate = parseFloat(stats.override_rate || 0);
  const lastTriggered = parseInt(stats.last_triggered || 0, 10);
  const createdAt = parseInt(rule.created_at || Date.now(), 10);

  const ageDays = (Date.now() - createdAt) / 86400000;
  const daysSinceTrigger = lastTriggered
    ? (Date.now() - lastTriggered * 1000) / 86400000
    : ageDays;

  const alerts = [];
  if (overrideRate > OVERRIDE_RATE_ALERT) {
    alerts.push({ type: 'high_override_rate', value: overrideRate });
  }
  if (daysSinceTrigger > STALE_DAYS) {
    alerts.push({ type: 'stale_rule', days_since_trigger: Math.floor(daysSinceTrigger) });
  }

  return {
    rule_id: ruleId,
    name: rule.name,
    severity: rule.severity,
    status: rule.status,
    daily_triggers: dailyTriggers,
    block_rate: blockRate,
    override_rate: overrideRate,
    days_since_trigger: Math.floor(daysSinceTrigger),
    age_days: Math.floor(ageDays),
    alerts,
    health: alerts.length === 0 ? 'healthy' : 'degraded',
  };
}

async function getAllRuleHealth(redisClient) {
  const activeIds = await redisClient.smembers('rules:active');
  const results = await Promise.all(activeIds.map((id) => getRuleHealth(id, redisClient)));
  return results.filter(Boolean);
}

/**
 * Runs the periodic rule health scan.
 * Called on an interval — flags degraded rules and logs summaries.
 */
async function runHealthScan(redisClient) {
  const healthData = await getAllRuleHealth(redisClient);
  const degraded = healthData.filter((r) => r.health === 'degraded');
  const stale = healthData.filter((r) => r.alerts.some((a) => a.type === 'stale_rule'));
  const highFP = healthData.filter((r) => r.alerts.some((a) => a.type === 'high_override_rate'));

  logger.info('Rule health scan complete', {
    total: healthData.length,
    degraded: degraded.length,
    stale: stale.length,
    high_fp: highFP.length,
  });

  // Auto-archive stale rules (candidates only — actual retirement requires operator confirmation)
  for (const rule of stale) {
    await redisClient.hset(`rule:${rule.rule_id}`, 'retirement_candidate', '1').catch(() => {});
    logger.warn('Rule flagged for retirement review', { ruleId: rule.rule_id, name: rule.name });
  }

  return { total: healthData.length, degraded: degraded.length, stale: stale.length };
}

module.exports = { getRuleHealth, getAllRuleHealth, runHealthScan };
