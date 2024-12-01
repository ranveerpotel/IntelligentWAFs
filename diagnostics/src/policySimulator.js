'use strict';

const { v4: uuidv4 } = require('uuid');
const logger = require('./logger');

// Promotion criteria from the technical design
const PROMOTION_CRITERIA = {
  minDetectionRate: 0.90,
  maxFPRate: 0.05,
  maxLatencyDeltaMs: 5,
};

/**
 * Runs a policy simulation against the stored traffic corpus.
 * The corpus segments are stored in Redis lists:
 *   - corpus:legit    → PII-stripped production traffic samples
 *   - corpus:attacks  → Synthetic attack request samples
 *   - corpus:canary   → Edge cases that previously caused false positives
 */
async function runSimulation(candidateRules, jobId, redisClient) {
  logger.info('Policy simulation started', { jobId, ruleCount: candidateRules.length });

  const results = {
    job_id: jobId,
    status: 'running',
    started_at: Date.now(),
    rules_tested: candidateRules.length,
    corpus_stats: {},
    detection_rate: null,
    false_positive_rate: null,
    canary_pass: null,
    promotion_eligible: false,
    failure_reasons: [],
  };

  await redisClient.hmset(`sim:${jobId}`, {
    status: 'running',
    started_at: results.started_at,
  });

  try {
    // Evaluate against attack corpus
    const attackSamples = await redisClient.lrange('corpus:attacks', 0, -1);
    let attackHits = 0;
    for (const sampleRaw of attackSamples) {
      try {
        const sample = JSON.parse(sampleRaw);
        if (matchesAnyRule(sample, candidateRules)) attackHits++;
      } catch { /* skip malformed */ }
    }
    const detectionRate = attackSamples.length > 0 ? attackHits / attackSamples.length : 0;

    // Evaluate against legitimate traffic corpus
    const legitSamples = await redisClient.lrange('corpus:legit', 0, -1);
    let legitHits = 0;
    for (const sampleRaw of legitSamples) {
      try {
        const sample = JSON.parse(sampleRaw);
        if (matchesAnyRule(sample, candidateRules)) legitHits++;
      } catch { /* skip malformed */ }
    }
    const fpRate = legitSamples.length > 0 ? legitHits / legitSamples.length : 0;

    // Evaluate against canary edge cases
    const canarySamples = await redisClient.lrange('corpus:canary', 0, -1);
    let canaryHits = 0;
    for (const sampleRaw of canarySamples) {
      try {
        const sample = JSON.parse(sampleRaw);
        if (matchesAnyRule(sample, candidateRules)) canaryHits++;
      } catch { /* skip malformed */ }
    }
    const canaryFPRate = canarySamples.length > 0 ? canaryHits / canarySamples.length : 0;
    const canaryPass = canaryFPRate === 0;

    // Estimate latency impact (rough: 0.1ms per pattern-match per request)
    const latencyDeltaMs = candidateRules.filter((r) => r.pattern).length * 0.15;

    // Determine promotion eligibility
    const failureReasons = [];
    if (detectionRate < PROMOTION_CRITERIA.minDetectionRate)
      failureReasons.push(`detection_rate ${detectionRate.toFixed(3)} < ${PROMOTION_CRITERIA.minDetectionRate}`);
    if (fpRate > PROMOTION_CRITERIA.maxFPRate)
      failureReasons.push(`fp_rate ${fpRate.toFixed(3)} > ${PROMOTION_CRITERIA.maxFPRate}`);
    if (!canaryPass)
      failureReasons.push(`canary_regression: ${canaryHits} new false positives on edge cases`);
    if (latencyDeltaMs > PROMOTION_CRITERIA.maxLatencyDeltaMs)
      failureReasons.push(`latency_delta ${latencyDeltaMs.toFixed(1)}ms > ${PROMOTION_CRITERIA.maxLatencyDeltaMs}ms`);

    Object.assign(results, {
      status: 'complete',
      completed_at: Date.now(),
      corpus_stats: {
        attack_samples: attackSamples.length,
        legit_samples: legitSamples.length,
        canary_samples: canarySamples.length,
      },
      detection_rate: parseFloat(detectionRate.toFixed(4)),
      false_positive_rate: parseFloat(fpRate.toFixed(4)),
      canary_pass: canaryPass,
      canary_fp_count: canaryHits,
      estimated_latency_delta_ms: parseFloat(latencyDeltaMs.toFixed(2)),
      promotion_eligible: failureReasons.length === 0,
      failure_reasons: failureReasons,
    });

    logger.info('Policy simulation complete', {
      jobId,
      detectionRate: detectionRate.toFixed(3),
      fpRate: fpRate.toFixed(3),
      eligible: results.promotion_eligible,
    });
  } catch (err) {
    results.status = 'failed';
    results.error = err.message;
    logger.error('Policy simulation failed', { jobId, err: err.message });
  }

  await redisClient.hmset(`sim:${jobId}`, {
    status: results.status,
    result: JSON.stringify(results),
    completed_at: Date.now(),
  });
  await redisClient.expire(`sim:${jobId}`, 86400);

  return results;
}

function matchesAnyRule(sample, rules) {
  const text = `${sample.method || 'GET'} ${sample.url || '/'} ${sample.body || ''}`;
  for (const rule of rules) {
    if (!rule.pattern) continue;
    try {
      if (new RegExp(rule.pattern, 'i').test(text)) return true;
    } catch { /* invalid pattern */ }
  }
  return false;
}

async function getSimulationResult(jobId, redisClient) {
  const data = await redisClient.hgetall(`sim:${jobId}`);
  if (!data) return null;
  if (data.result) {
    try { return JSON.parse(data.result); } catch { /* fall through */ }
  }
  return data;
}

module.exports = { runSimulation, getSimulationResult };
