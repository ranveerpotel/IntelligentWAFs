'use strict';

require('dotenv').config();

const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const config = require('./config');
const logger = require('./utils/logger');
const { registry } = require('./utils/metrics');
const redis = require('./services/redis');
const mlClient = require('./services/mlClient');
const tiClient = require('./services/threatIntelClient');

const rateLimitMiddleware = require('./middleware/rateLimit');
const trafficAnalyzerMiddleware = require('./middleware/trafficAnalyzer');
const apiProtectionMiddleware = require('./middleware/apiProtection');
const botMitigationMiddleware = require('./middleware/botMitigation');
const requestInspectMiddleware = require('./middleware/requestInspect');

const app = express();

// ── Request parsing ────────────────────────────────────────────────────────
app.use((req, res, next) => {
  let data = '';
  req.on('data', (chunk) => { data += chunk; });
  req.on('end', () => {
    req.rawBody = data;
    try {
      const ct = req.headers['content-type'] || '';
      if (ct.includes('application/json') && data) {
        req.body = JSON.parse(data);
      } else {
        req.body = data;
      }
    } catch {
      req.body = data;
    }
    next();
  });
});

// ── Admin API key guard for internal endpoints ─────────────────────────────
function requireAdminKey(req, res, next) {
  const key = req.headers['x-admin-key'];
  if (!key || key !== config.adminApiKey) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  next();
}

// ── Health + metrics ───────────────────────────────────────────────────────
app.get('/health', async (req, res) => {
  const checks = await Promise.allSettled([
    redis.ping(),
    mlClient.healthCheck(),
    tiClient.healthCheck(),
  ]);

  const [redisCheck, mlCheck, tiCheck] = checks;
  const healthy = redisCheck.status === 'fulfilled';

  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'healthy' : 'degraded',
    checks: {
      redis: redisCheck.status === 'fulfilled' ? 'ok' : 'error',
      ml_service: mlCheck.value?.status || 'unknown',
      threat_intel: tiCheck.value?.status || 'unknown',
    },
    ts: new Date().toISOString(),
  });
});

app.get('/metrics', requireAdminKey, async (req, res) => {
  res.set('Content-Type', registry.contentType);
  res.end(await registry.metrics());
});

// Admin: reload WAF rules from threat intel service
app.post('/admin/rules/reload', requireAdminKey, async (req, res) => {
  const rules = await tiClient.getActiveRules();
  const client = redis.getClient();
  const pipe = client.pipeline();

  for (const rule of rules) {
    pipe.hmset(`rule:${rule.id}`, {
      name: rule.name,
      pattern: rule.pattern,
      severity: rule.severity || 'medium',
      created_at: rule.created_at || Date.now(),
    });
    pipe.sadd('rules:active', rule.id);
  }

  await pipe.exec();
  logger.info('WAF rules reloaded', { count: rules.length });
  res.json({ reloaded: rules.length });
});

// ── WAF inspection pipeline (ordered middleware chain) ──────────────────────
app.use(rateLimitMiddleware());
app.use(trafficAnalyzerMiddleware());
app.use(apiProtectionMiddleware());
app.use(botMitigationMiddleware());
app.use(requestInspectMiddleware());

// ── Reverse proxy to backend ──────────────────────────────────────────────
app.use(
  '/',
  createProxyMiddleware({
    target: config.backendUrl,
    changeOrigin: true,
    selfHandleResponse: false,
    on: {
      error: (err, req, res) => {
        logger.error('Proxy error', { err: err.message, path: req.path });
        if (!res.headersSent) {
          res.status(502).json({ error: 'bad_gateway' });
        }
      },
      proxyReq: (proxyReq, req) => {
        // Forward WAF metadata to backend as internal headers
        if (req.waap?.requestId) proxyReq.setHeader('X-Waap-Request-ID', req.waap.requestId);
        if (req.waap?.riskScore !== undefined) {
          proxyReq.setHeader('X-Waap-Risk-Score', req.waap.riskScore.toFixed(4));
        }
        if (req.waap?.attackClass) proxyReq.setHeader('X-Waap-Attack-Class', req.waap.attackClass);
        if (req.waap?.sessionId) proxyReq.setHeader('X-Waap-Session-ID', req.waap.sessionId);
        // Re-inject body consumed by our raw-body parser; do NOT call end() — hpm does that
        if (req.rawBody && ['POST', 'PUT', 'PATCH'].includes(req.method)) {
          const raw = Buffer.from(req.rawBody);
          proxyReq.setHeader('Content-Length', raw.length);
          proxyReq.write(raw);
        }
      },
    },
  })
);

// ── Graceful shutdown ──────────────────────────────────────────────────────
async function shutdown(signal) {
  logger.info(`Received ${signal}, shutting down`);
  const client = redis.getClient();
  await client.quit().catch(() => {});
  process.exit(0);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// ── Start server ───────────────────────────────────────────────────────────
app.listen(config.port, () => {
  logger.info('WAAP proxy started', {
    port: config.port,
    backend: config.backendUrl,
    nodeEnv: config.nodeEnv,
  });
});

module.exports = app; // for testing
