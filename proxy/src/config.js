'use strict';

require('dotenv').config();

const required = (name) => {
  if (!process.env[name]) throw new Error(`Missing required env var: ${name}`);
  return process.env[name];
};

const opt = (name, def) => process.env[name] ?? def;

module.exports = {
  port: parseInt(opt('PORT', '8080'), 10),
  backendUrl: required('BACKEND_URL'),

  redis: {
    url: opt('REDIS_URL', 'redis://redis:6379'),
  },

  services: {
    mlUrl: opt('ML_SERVICE_URL', 'http://ml-service:8000'),
    threatIntelUrl: opt('THREAT_INTEL_URL', 'http://threat-intel:8001'),
    diagnosticsUrl: opt('DIAGNOSTICS_URL', 'http://diagnostics:8002'),
  },

  thresholds: {
    block: parseFloat(opt('BLOCK_THRESHOLD', '0.80')),
    challenge: parseFloat(opt('CHALLENGE_THRESHOLD', '0.60')),
    mlInspect: parseFloat(opt('ML_THRESHOLD', '0.30')),
  },

  rateLimit: {
    rpm: parseInt(opt('RATE_LIMIT_RPM', '600'), 10),
    burstMultiplier: parseFloat(opt('RATE_BURST_MULTIPLIER', '1.5')),
  },

  replay: {
    windowSecs: parseInt(opt('REPLAY_WINDOW_SECS', '300'), 10),
    hmacEnabled: opt('HMAC_ENABLED', 'false') === 'true',
    hmacSecret: opt('HMAC_SECRET', ''),
  },

  bot: {
    jsChallengeThreshold: parseFloat(opt('BOT_JS_CHALLENGE_THRESHOLD', '0.35')),
    captchaThreshold: parseFloat(opt('BOT_CAPTCHA_THRESHOLD', '0.60')),
    powThreshold: parseFloat(opt('BOT_POW_THRESHOLD', '0.80')),
  },

  openapi: {
    specsDir: opt('OPENAPI_SPECS_DIR', '/etc/waap/openapi'),
    enabled: opt('OPENAPI_VALIDATION_ENABLED', 'true') === 'true',
  },

  adminApiKey: required('ADMIN_API_KEY'),

  logLevel: opt('LOG_LEVEL', 'info'),
  nodeEnv: opt('NODE_ENV', 'production'),
};
