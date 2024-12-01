'use strict';
const client = require('prom-client');
const registry = new client.Registry();
client.collectDefaultMetrics({ register: registry });

const shadowTestResults = new client.Counter({
  name: 'waap_shadow_results_total',
  help: 'Shadow mode test result counts',
  labelNames: ['rule_id', 'result'],
  registers: [registry],
});

module.exports = { registry, shadowTestResults };
