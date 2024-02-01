'use strict';

const client = require('prom-client');

const registry = new client.Registry();
client.collectDefaultMetrics({ register: registry });

const requestsTotal = new client.Counter({
  name: 'waap_requests_total',
  help: 'Total requests processed by the WAF proxy',
  labelNames: ['method', 'decision', 'attack_class'],
  registers: [registry],
});

const inspectionDuration = new client.Histogram({
  name: 'waap_inspection_duration_ms',
  help: 'WAF inspection pipeline duration in milliseconds',
  labelNames: ['tier'],
  buckets: [0.5, 1, 2, 5, 10, 20, 50, 100],
  registers: [registry],
});

const riskScoreDistribution = new client.Histogram({
  name: 'waap_risk_score',
  help: 'Distribution of final risk scores',
  buckets: [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
  registers: [registry],
});

const botScoreDistribution = new client.Histogram({
  name: 'waap_bot_score',
  help: 'Distribution of bot probability scores',
  buckets: [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
  registers: [registry],
});

const mlServiceErrors = new client.Counter({
  name: 'waap_ml_service_errors_total',
  help: 'ML service call failures',
  labelNames: ['reason'],
  registers: [registry],
});

const rateLimitedRequests = new client.Counter({
  name: 'waap_rate_limited_total',
  help: 'Requests rejected by rate limiter',
  labelNames: ['client_type'],
  registers: [registry],
});

const shadowTestResults = new client.Counter({
  name: 'waap_shadow_results_total',
  help: 'Shadow mode evaluation results',
  labelNames: ['rule_id', 'result'],
  registers: [registry],
});

module.exports = {
  registry,
  requestsTotal,
  inspectionDuration,
  riskScoreDistribution,
  botScoreDistribution,
  mlServiceErrors,
  rateLimitedRequests,
  shadowTestResults,
};
