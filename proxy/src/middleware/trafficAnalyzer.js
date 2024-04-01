'use strict';

const crypto = require('crypto');
const redis = require('../services/redis');
const logger = require('../utils/logger');

const EWMA_ALPHA = 0.1;
const ANOMALY_SIGMA_THRESHOLD = 3;
const SESSION_TTL_SECS = 1800;
const BASELINE_TTL_SECS = 86400;

function pathHash(req) {
  const method = req.method.toUpperCase();
  // Normalize path: replace numeric segments to avoid cardinality explosion
  const normalizedPath = (req.path || '/').replace(/\/\d+/g, '/{id}');
  return crypto.createHash('md5').update(`${method}:${normalizedPath}`).digest('hex').slice(0, 12);
}

function deriveSessionId(req) {
  // Prefer explicit session header, then JWT sub, then IP+UA fingerprint
  if (req.headers['x-session-id']) return req.headers['x-session-id'];

  const auth = req.headers['authorization'];
  if (auth?.startsWith('Bearer ')) {
    try {
      const payload = JSON.parse(Buffer.from(auth.split('.')[1], 'base64').toString());
      if (payload.sub) return `jwt:${payload.sub}`;
    } catch { /* ignore */ }
  }

  const ua = req.headers['user-agent'] || '';
  const ip = req.waap?.clientId || 'unknown';
  return `fp:${crypto.createHash('md5').update(`${ip}:${ua}`).digest('hex').slice(0, 16)}`;
}

module.exports = function trafficAnalyzerMiddleware() {
  return async function trafficAnalyzer(req, res, next) {
    const ph = pathHash(req);
    const sessionId = deriveSessionId(req);
    const now = Date.now();

    req.waap = req.waap || {};
    req.waap.sessionId = sessionId;

    const client = redis.getClient();

    // Load session state and baseline in parallel
    const [sessionRaw, baselineRaw] = await Promise.all([
      client.hgetall(`session:${sessionId}`),
      client.hgetall(`baseline:${ph}`),
    ]).catch(() => [null, null]);

    const session = sessionRaw || {};
    const firstSeen = parseInt(session.first_seen || now, 10);
    const lastSeen = parseInt(session.last_seen || now, 10);
    const requestCount = parseInt(session.request_count || 0, 10) + 1;
    const errorCount = parseInt(session.error_count || 0, 10);
    const timeSinceLastRequest = lastSeen ? (now - lastSeen) / 1000 : 0;

    // Track endpoint diversity
    const endpointSetKey = `session_eps:${sessionId}`;
    const uniqueEndpoints = await client.pfcount(endpointSetKey).catch(() => 0);
    await client.pfadd(endpointSetKey, ph).catch(() => {});
    await client.expire(endpointSetKey, SESSION_TTL_SECS).catch(() => {});

    // Inter-request timing
    const timings = JSON.parse(session.timings || '[]');
    timings.push(timeSinceLastRequest);
    if (timings.length > 20) timings.shift();
    const avgTiming = timings.reduce((a, b) => a + b, 0) / timings.length;
    const interRequestStd = Math.sqrt(
      timings.reduce((sum, t) => sum + Math.pow(t - avgTiming, 2), 0) / timings.length
    ) || 0;

    // Behavioral baseline EWMA update
    const baseline = baselineRaw || {};
    const bmean = parseFloat(baseline.mean || requestCount);
    const bvar = parseFloat(baseline.variance || 1);
    const newMean = EWMA_ALPHA * requestCount + (1 - EWMA_ALPHA) * bmean;
    const newVar = EWMA_ALPHA * Math.pow(requestCount - newMean, 2) + (1 - EWMA_ALPHA) * bvar;
    const stdDev = Math.sqrt(Math.max(newVar, 0.01));
    const baselineAnomalyScore = Math.abs(requestCount - newMean) / stdDev;
    const isBaselineAnomaly = baselineAnomalyScore > ANOMALY_SIGMA_THRESHOLD;

    // Persist session state
    const sessionData = {
      first_seen: firstSeen,
      last_seen: now,
      request_count: requestCount,
      error_count: errorCount,
      timings: JSON.stringify(timings),
    };

    // Persist baseline
    const baselineData = { mean: newMean, variance: newVar, last_update: now };

    await Promise.all([
      client.hmset(`session:${sessionId}`, sessionData),
      client.expire(`session:${sessionId}`, SESSION_TTL_SECS),
      client.hmset(`baseline:${ph}`, baselineData),
      client.expire(`baseline:${ph}`, BASELINE_TTL_SECS),
    ]).catch((err) => logger.error('Traffic analyzer Redis write failed', { err: err.message }));

    // Attach session state to request for downstream middleware
    req.waap.sessionState = {
      sessionId,
      sessionAgeSecs: (now - firstSeen) / 1000,
      requestCount,
      errorRate: requestCount > 0 ? errorCount / requestCount : 0,
      timeSinceLastRequest,
      interRequestStd,
      uniqueEndpoints1h: uniqueEndpoints,
      requestBurst: timeSinceLastRequest < 0.5 ? 1 : 0,
      baselineAnomalyScore,
      isBaselineAnomaly,
    };

    if (isBaselineAnomaly) {
      logger.warn('Behavioral baseline anomaly', {
        sessionId,
        anomalyScore: baselineAnomalyScore.toFixed(2),
        requestCount,
        baselineMean: newMean.toFixed(2),
      });
    }

    // Increment error count on response finish if it's a 4xx/5xx
    res.on('finish', () => {
      if (res.statusCode >= 400) {
        client.hincrby(`session:${sessionId}`, 'error_count', 1).catch(() => {});
      }
    });

    next();
  };
};
