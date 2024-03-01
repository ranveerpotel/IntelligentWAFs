'use strict';

const redis = require('../services/redis');
const config = require('../config');
const logger = require('../utils/logger');
const { rateLimitedRequests } = require('../utils/metrics');

// Token bucket implemented as a Redis Lua script for atomicity
// Returns [allowed (1/0), remaining_tokens, retry_after_ms]
const TOKEN_BUCKET_SCRIPT = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local refill_rate = tonumber(ARGV[3])
local requested = tonumber(ARGV[4])

local bucket = redis.call('HMGET', key, 'tokens', 'last_refill')
local tokens = tonumber(bucket[1])
local last_refill = tonumber(bucket[2])

if tokens == nil then
  tokens = capacity
  last_refill = now
end

-- Refill tokens based on elapsed time
local elapsed = now - last_refill
local added = elapsed * refill_rate
tokens = math.min(capacity, tokens + added)
last_refill = now

if tokens >= requested then
  tokens = tokens - requested
  redis.call('HMSET', key, 'tokens', tokens, 'last_refill', last_refill)
  redis.call('PEXPIRE', key, 60000)
  return {1, math.floor(tokens), 0}
else
  -- Calculate time until 1 token is available
  local wait_ms = math.ceil((1 - tokens) / refill_rate * 1000)
  redis.call('HMSET', key, 'tokens', tokens, 'last_refill', last_refill)
  redis.call('PEXPIRE', key, 60000)
  return {0, 0, wait_ms}
end
`;

function getClientId(req) {
  // Prefer real IP from trusted proxy headers over socket address
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) return forwarded.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

module.exports = function rateLimitMiddleware() {
  const { rpm, burstMultiplier } = config.rateLimit;
  const refillRatePerMs = rpm / 60000; // tokens per millisecond
  const capacity = Math.ceil(rpm * burstMultiplier);

  return async function rateLimit(req, res, next) {
    if (req.path === '/health' || req.path === '/metrics') return next();

    const clientId = getClientId(req);
    const key = `rate:${clientId}`;
    const now = Date.now();

    try {
      const client = redis.getClient();
      const [allowed, remaining, retryAfterMs] = await client.eval(
        TOKEN_BUCKET_SCRIPT,
        1,
        key,
        now,
        capacity,
        refillRatePerMs,
        1
      );

      res.setHeader('X-RateLimit-Limit', rpm);
      res.setHeader('X-RateLimit-Remaining', remaining);

      if (!allowed) {
        rateLimitedRequests.inc({ client_type: 'ip' });
        res.setHeader('Retry-After', Math.ceil(retryAfterMs / 1000));
        logger.warn('Rate limit exceeded', { clientId, retryAfterMs });
        return res.status(429).json({
          error: 'rate_limit_exceeded',
          message: 'Too many requests',
          retry_after_ms: retryAfterMs,
        });
      }

      req.waap = req.waap || {};
      req.waap.clientId = clientId;
      next();
    } catch (err) {
      // Fail open on Redis errors to avoid blocking legitimate traffic
      logger.error('Rate limit Redis error', { err: err.message, clientId });
      req.waap = req.waap || {};
      req.waap.clientId = clientId;
      next();
    }
  };
};
