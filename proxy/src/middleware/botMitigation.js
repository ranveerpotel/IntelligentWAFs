'use strict';

const crypto = require('crypto');
const redis = require('../services/redis');
const mlClient = require('../services/mlClient');
const { computeJA3FromSocket, computeHeaderFingerprint, classifyFingerprint } = require('../utils/ja3');
const config = require('../config');
const logger = require('../utils/logger');
const { botScoreDistribution } = require('../utils/metrics');

const CHALLENGE_COOKIE = 'waap_challenge';
const POW_DIFFICULTY = 4;

function getCookie(req, name) {
  const header = req.headers['cookie'];
  if (!header) return null;
  const match = header.match(new RegExp('(?:^|; )' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=([^;]*)'));
  return match ? decodeURIComponent(match[1]) : null;
}

// JavaScript execution challenge injected into HTML response
function buildJSChallenge(challengeToken) {
  return `<!DOCTYPE html><html><head><title>Security Check</title></head><body>
<p>Completing security verification...</p>
<script>
(function(){
  var t="${challengeToken}";
  var h=0;var s="";
  for(var i=0;i<t.length;i++){h=((h<<5)-h)+t.charCodeAt(i);h|=0;}
  document.cookie="${CHALLENGE_COOKIE}="+encodeURIComponent(t+"."+h.toString(16))+"; path=/; SameSite=Lax";
  setTimeout(function(){window.location.reload();}, 100);
})();
</script></body></html>`;
}

// Proof-of-work challenge page
function buildPOWChallenge(challengeId, target) {
  return `<!DOCTYPE html><html><head><title>Security Verification</title></head><body>
<p id="status">Completing security verification... This may take a moment.</p>
<script>
(async function(){
  const target = "${target}";
  const cid = "${challengeId}";
  let nonce = 0;
  while(true){
    const candidate = cid + ":" + nonce;
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(candidate));
    const hex = Array.from(new Uint8Array(buf)).map(b=>b.toString(16).padStart(2,'0')).join('');
    if(hex.startsWith(target)){
      document.cookie="${CHALLENGE_COOKIE}_pow="+encodeURIComponent(cid+"."+nonce)+"; path=/; SameSite=Lax";
      document.getElementById("status").textContent = "Verification complete. Redirecting...";
      setTimeout(()=>window.location.reload(), 200);
      break;
    }
    nonce++;
  }
})();
</script></body></html>`;
}

async function getSessionBotScore(sessionId, req) {
  const client = redis.getClient();

  // Check cached score first (valid for 60s per session)
  const cached = await client.get(`bot_score:${sessionId}`).catch(() => null);
  if (cached !== null) return parseFloat(cached);

  // Build session request sequence for LSTM
  const seqKey = `bot_seq:${sessionId}`;
  const nowMs = Date.now();
  const entry = JSON.stringify({
    ts: nowMs,
    method: req.method,
    path: req.path,
    ua_len: (req.headers['user-agent'] || '').length,
    body_len: req.headers['content-length'] || 0,
  });

  await client.rpush(seqKey, entry).catch(() => {});
  await client.ltrim(seqKey, -20, -1).catch(() => {});
  await client.expire(seqKey, 1800).catch(() => {});

  const seqRaw = await client.lrange(seqKey, 0, -1).catch(() => []);
  const sequence = seqRaw.map((s) => { try { return JSON.parse(s); } catch { return null; } }).filter(Boolean);

  // JA3 fingerprint from socket
  const ja3 = computeJA3FromSocket(req.socket);
  const headerFp = computeHeaderFingerprint(req.headers);
  const fingerprintHash = ja3?.hash || headerFp;
  const fpClassification = classifyFingerprint(ja3?.hash || '', null);

  // If it's a known bot fingerprint, short-circuit with high score
  if (fpClassification.classification === 'known_bot') {
    await client.setex(`bot_score:${sessionId}`, 60, fpClassification.score.toString());
    return fpClassification.score;
  }

  // Call ML service for LSTM behavioral scoring
  const mlResult = await mlClient.getBotScore({ sessionId, requestSequence: sequence, fingerprintHash });

  let botScore;
  if (mlResult) {
    // Weighted combination: 40% passive fingerprint + 60% LSTM behavioral
    botScore = 0.4 * fpClassification.score + 0.6 * mlResult.bot_probability;
  } else {
    // ML unavailable — use fingerprint score only with reduced confidence
    botScore = fpClassification.score;
  }

  await client.setex(`bot_score:${sessionId}`, 60, botScore.toString()).catch(() => {});
  return botScore;
}

function verifyChallengeResponse(req, challengeType) {
  const cookie = getCookie(req, CHALLENGE_COOKIE) || '';
  if (!cookie) return false;

  if (challengeType === 'js') {
    // Verify token.hash format
    const [token, hashHex] = decodeURIComponent(cookie).split('.');
    let expected = 0;
    for (let i = 0; i < token.length; i++) {
      expected = ((expected << 5) - expected) + token.charCodeAt(i);
      expected |= 0;
    }
    return parseInt(hashHex, 16) === expected;
  }

  return false;
}

module.exports = function botMitigationMiddleware() {
  const { jsChallengeThreshold, captchaThreshold, powThreshold } = config.bot;

  return async function botMitigation(req, res, next) {
    req.waap = req.waap || {};
    const sessionId = req.waap.sessionId || 'unknown';

    // Skip challenge logic for non-browser endpoints (APIs with explicit content-type)
    const isJsonApi = req.headers['content-type']?.includes('application/json') &&
      !req.headers['accept']?.includes('text/html');

    try {
      const botScore = await getSessionBotScore(sessionId, req);
      req.waap.botScore = botScore;
      botScoreDistribution.observe(botScore);

      logger.debug('Bot score computed', { sessionId, botScore: botScore.toFixed(3) });

      // For JSON API requests: record score, don't serve HTML challenges
      if (isJsonApi) {
        if (botScore > powThreshold) {
          req.waap.riskFactors = req.waap.riskFactors || [];
          req.waap.riskFactors.push({ factor: 'high_bot_score', score: botScore });
        }
        return next();
      }

      // Proof-of-work challenge tier
      if (botScore >= powThreshold) {
        if (!verifyChallengeResponse(req, 'pow')) {
          const challengeId = crypto.randomBytes(16).toString('hex');
          const target = '0'.repeat(POW_DIFFICULTY);
          logger.warn('Serving PoW challenge', { sessionId, botScore: botScore.toFixed(3) });
          return res.status(202).type('html').send(buildPOWChallenge(challengeId, target));
        }
      }

      // CAPTCHA challenge tier
      if (botScore >= captchaThreshold) {
        const captchaUrl = process.env.CAPTCHA_REDIRECT_URL;
        if (captchaUrl && !getCookie(req, CHALLENGE_COOKIE)) {
          logger.warn('Redirecting to CAPTCHA', { sessionId, botScore: botScore.toFixed(3) });
          return res.redirect(302, `${captchaUrl}?return=${encodeURIComponent(req.url)}`);
        }
      }

      // JavaScript execution challenge tier
      if (botScore >= jsChallengeThreshold) {
        if (!verifyChallengeResponse(req, 'js')) {
          const challengeToken = crypto.randomBytes(16).toString('hex');
          logger.warn('Serving JS challenge', { sessionId, botScore: botScore.toFixed(3) });
          return res.status(202).type('html').send(buildJSChallenge(challengeToken));
        }
      }

      next();
    } catch (err) {
      logger.error('Bot mitigation error', { err: err.message, sessionId });
      next(); // fail open
    }
  };
};
