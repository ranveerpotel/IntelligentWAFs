'use strict';

require('dotenv').config();

const express = require('express');
const { v4: uuidv4 } = require('uuid');
const redisModule = require('./redis');
const Redis = require('ioredis');
const { startShadowSubscriber, getShadowStats, evaluatePromotion } = require('./shadowMode');
const { runSimulation, getSimulationResult } = require('./policySimulator');
const { getRuleHealth, getAllRuleHealth, runHealthScan } = require('./ruleMonitor');
const logger = require('./logger');
const { registry } = require('./metrics');

const app = express();
app.use(express.json());

const PORT = parseInt(process.env.PORT || '8002', 10);
const ADMIN_KEY = process.env.ADMIN_API_KEY || '';

function requireAdminKey(req, res, next) {
  if (ADMIN_KEY && req.headers['x-admin-key'] !== ADMIN_KEY) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  next();
}

// ── Shadow Mode ────────────────────────────────────────────────────────────

app.post('/v1/shadow/enqueue', requireAdminKey, async (req, res) => {
  const { rule_id } = req.body;
  if (!rule_id) return res.status(400).json({ error: 'rule_id required' });

  const client = redisModule.getClient();
  await client.hset(`rule:${rule_id}`, 'status', 'shadow');
  await client.sadd('rules:shadow', rule_id);
  await client.srem('rules:active', rule_id);
  logger.info('Rule enqueued for shadow testing', { rule_id });
  res.json({ status: 'shadow', rule_id });
});

app.get('/v1/shadow/:ruleId/stats', requireAdminKey, async (req, res) => {
  const stats = await getShadowStats(req.params.ruleId, redisModule.getClient());
  if (!stats) return res.status(404).json({ error: 'no_shadow_data' });
  res.json(stats);
});

app.post('/v1/shadow/:ruleId/promote', requireAdminKey, async (req, res) => {
  const { ruleId } = req.params;
  const client = redisModule.getClient();
  const evaluation = await evaluatePromotion(ruleId, client);

  if (!evaluation.eligible) {
    return res.status(409).json({ eligible: false, reason: evaluation.reason, stats: evaluation.stats });
  }

  await client.hset(`rule:${ruleId}`, 'status', 'active');
  await client.sadd('rules:active', ruleId);
  await client.srem('rules:shadow', ruleId);

  logger.info('Rule promoted from shadow to active', { ruleId });
  res.json({ promoted: true, ruleId, stats: evaluation.stats });
});

// ── Policy Simulation ──────────────────────────────────────────────────────

app.post('/v1/simulate', requireAdminKey, async (req, res) => {
  const { rules } = req.body;
  if (!Array.isArray(rules) || rules.length === 0) {
    return res.status(400).json({ error: 'rules array required' });
  }

  const jobId = uuidv4();
  const client = redisModule.getClient();

  // Run simulation asynchronously
  setImmediate(() => runSimulation(rules, jobId, client));

  res.status(202).json({ job_id: jobId, status: 'queued' });
});

app.get('/v1/simulate/:jobId', requireAdminKey, async (req, res) => {
  const result = await getSimulationResult(req.params.jobId, redisModule.getClient());
  if (!result) return res.status(404).json({ error: 'job_not_found' });
  res.json(result);
});

// ── Rule Health ────────────────────────────────────────────────────────────

app.get('/v1/rules/health', requireAdminKey, async (req, res) => {
  const health = await getAllRuleHealth(redisModule.getClient());
  res.json({ rules: health, total: health.length, degraded: health.filter((r) => r.health === 'degraded').length });
});

app.get('/v1/rules/:ruleId/health', requireAdminKey, async (req, res) => {
  const health = await getRuleHealth(req.params.ruleId, redisModule.getClient());
  if (!health) return res.status(404).json({ error: 'rule_not_found' });
  res.json(health);
});

app.post('/v1/rules/:ruleId/retire', requireAdminKey, async (req, res) => {
  const client = redisModule.getClient();
  await client.hset(`rule:${req.params.ruleId}`, 'status', 'retired');
  await client.srem('rules:active', req.params.ruleId);
  await client.sadd('rules:retired', req.params.ruleId);
  logger.info('Rule retired', { ruleId: req.params.ruleId });
  res.json({ retired: true, ruleId: req.params.ruleId });
});

// ── Health + Metrics ───────────────────────────────────────────────────────

app.get('/health', (req, res) => res.json({ status: 'healthy' }));

app.get('/metrics', requireAdminKey, async (req, res) => {
  res.set('Content-Type', registry.contentType);
  res.end(await registry.metrics());
});

// ── Start ──────────────────────────────────────────────────────────────────

async function main() {
  const client = redisModule.getClient();
  // Create a dedicated subscriber connection (cannot use commands on a subscribed client)
  const subscriberClient = new Redis(process.env.REDIS_URL || 'redis://redis:6379');
  await startShadowSubscriber(client, subscriberClient);

  // Periodic rule health scan every 6 hours
  setInterval(() => runHealthScan(client), 6 * 3600 * 1000);

  app.listen(PORT, () => logger.info('Diagnostics service started', { port: PORT }));
}

main().catch((err) => {
  logger.error('Startup failed', { err: err.message });
  process.exit(1);
});
