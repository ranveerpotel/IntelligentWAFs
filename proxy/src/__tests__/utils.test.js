'use strict';

const { classifyFingerprint, computeHeaderFingerprint, KNOWN_BOT_FINGERPRINTS, KNOWN_BROWSERS } = require('../utils/ja3');

// ─── JA3 fingerprinting ────────────────────────────────────────────────────

describe('classifyFingerprint', () => {
  test('known bot hash returns known_bot with high score', () => {
    const botHash = [...KNOWN_BOT_FINGERPRINTS][0];
    const result = classifyFingerprint(botHash, null);
    expect(result.classification).toBe('known_bot');
    expect(result.score).toBeGreaterThan(0.9);
  });

  test('known browser hash returns known_browser with low score', () => {
    const browserHash = [...KNOWN_BROWSERS][0];
    const result = classifyFingerprint(browserHash, null);
    expect(result.classification).toBe('known_browser');
    expect(result.score).toBeLessThan(0.1);
  });

  test('unknown hash returns unknown with moderate score', () => {
    const result = classifyFingerprint('000000000000000000000000deadbeef', null);
    expect(result.classification).toBe('unknown');
    expect(result.score).toBeGreaterThan(0);
    expect(result.score).toBeLessThan(1);
  });
});

describe('computeHeaderFingerprint', () => {
  test('returns a 32-char MD5 hex string', () => {
    const fp = computeHeaderFingerprint({
      'user-agent': 'Mozilla/5.0',
      'accept': 'text/html',
      'accept-encoding': 'gzip',
      'accept-language': 'en-US',
      'connection': 'keep-alive',
    });
    expect(typeof fp).toBe('string');
    expect(fp).toHaveLength(32);
  });

  test('identical headers produce identical fingerprints', () => {
    const headers = { 'user-agent': 'TestBot/1.0', 'accept': '*/*' };
    expect(computeHeaderFingerprint(headers)).toBe(computeHeaderFingerprint(headers));
  });

  test('different user-agents produce different fingerprints', () => {
    const fp1 = computeHeaderFingerprint({ 'user-agent': 'Chrome/120' });
    const fp2 = computeHeaderFingerprint({ 'user-agent': 'python-requests/2.31' });
    expect(fp1).not.toBe(fp2);
  });

  test('handles missing headers gracefully', () => {
    expect(() => computeHeaderFingerprint({})).not.toThrow();
  });
});

// ─── Feature extractor ────────────────────────────────────────────────────

const { entropy, patternScore } = (() => {
  // Extract unexported helpers via module internals test
  const mod = require('../utils/featureExtractor');
  return mod;
})();

describe('entropy', () => {
  test('empty string returns 0', () => {
    expect(entropy('')).toBe(0);
  });

  test('uniform string has low entropy', () => {
    expect(entropy('aaaaaaaaaa')).toBe(0);
  });

  test('random-looking string has higher entropy than uniform', () => {
    const low = entropy('aaaaaaaaaa');
    const high = entropy('aAbBcCdDeE');
    expect(high).toBeGreaterThan(low);
  });
});

describe('patternScore', () => {
  test('returns 0 for null input', () => {
    expect(patternScore(null, [/test/])).toBe(0);
  });

  test('returns > 0 when a pattern matches', () => {
    expect(patternScore('SELECT * FROM users', [/\bselect\b/i])).toBeGreaterThan(0);
  });

  test('score is capped at 1.0', () => {
    const patterns = [/a/, /a/, /a/, /a/, /a/];
    expect(patternScore('aaaa', patterns)).toBeLessThanOrEqual(1.0);
  });
});
