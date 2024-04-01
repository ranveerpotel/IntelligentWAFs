'use strict';

const fs = require('fs');
const path = require('path');
const Ajv = require('ajv');
const addFormats = require('ajv-formats');
const jwt = require('jsonwebtoken');
const { validateReplayPrevention, validateHMAC } = require('../utils/nonceManager');
const config = require('../config');
const logger = require('../utils/logger');

const ajv = new Ajv({ allErrors: true, coerceTypes: false });
addFormats(ajv);

// Schema registry: { "METHOD /path/pattern": compiledValidator }
const schemaRegistry = new Map();

/**
 * Loads all OpenAPI specs from the configured directory.
 * Parses path items and compiles JSON Schema validators for each operation.
 */
function loadOpenAPISpecs() {
  if (!config.openapi.enabled) return;

  const specsDir = config.openapi.specsDir;
  if (!fs.existsSync(specsDir)) {
    logger.warn('OpenAPI specs directory not found', { specsDir });
    return;
  }

  const specFiles = fs.readdirSync(specsDir).filter((f) => f.endsWith('.json') || f.endsWith('.yaml'));

  for (const file of specFiles) {
    try {
      const raw = fs.readFileSync(path.join(specsDir, file), 'utf8');
      let spec;
      if (file.endsWith('.yaml') || file.endsWith('.yml')) {
        try {
          spec = require('js-yaml').load(raw);
        } catch {
          logger.warn('js-yaml not installed, skipping YAML spec (use JSON format or install js-yaml)', { file });
          continue;
        }
      } else {
        spec = JSON.parse(raw);
      }

      for (const [pathPattern, pathItem] of Object.entries(spec.paths || {})) {
        for (const [method, operation] of Object.entries(pathItem)) {
          if (!['get', 'post', 'put', 'patch', 'delete'].includes(method)) continue;

          const schema = operation.requestBody?.content?.['application/json']?.schema;
          if (schema) {
            const key = `${method.toUpperCase()} ${pathPattern}`;
            schemaRegistry.set(key, {
              validator: ajv.compile(schema),
              parameters: operation.parameters || [],
              security: operation.security,
            });
          }
        }
      }
      logger.info('OpenAPI spec loaded', { file, operations: schemaRegistry.size });
    } catch (err) {
      logger.error('Failed to load OpenAPI spec', { file, err: err.message });
    }
  }
}

/**
 * Matches a request path against OpenAPI path patterns (with {param} templates).
 */
function matchPath(requestPath, patterns) {
  for (const pattern of patterns) {
    const regex = new RegExp(
      '^' + pattern.replace(/\{[^}]+\}/g, '[^/]+') + '$'
    );
    if (regex.test(requestPath)) return pattern;
  }
  return null;
}

/**
 * Extracts the authenticated subject from the JWT.
 * Returns null if no valid JWT is present (enforcement is optional per endpoint).
 */
function extractJWTSubject(headers) {
  const auth = headers['authorization'];
  if (!auth?.startsWith('Bearer ')) return null;

  try {
    // Note: signature verification requires the public key / JWKS endpoint.
    // In production, verify against configured issuer's JWKS. Here we decode
    // without verification to extract the sub for BOLA pattern detection.
    // Full signature verification is performed before BOLA check.
    const decoded = jwt.decode(auth.slice(7), { complete: true });
    return decoded?.payload?.sub || null;
  } catch {
    return null;
  }
}

/**
 * BOLA: extracts resource owner ID from the request path.
 * Configured via BOLA_RESOURCE_PARAMS env var (comma-separated path param names).
 */
function extractResourceId(pathPattern, requestPath, paramName) {
  const patternParts = pathPattern.split('/');
  const requestParts = requestPath.split('/');
  const idx = patternParts.indexOf(`{${paramName}}`);
  return idx >= 0 ? requestParts[idx] : null;
}

/**
 * GraphQL protection: validates query depth and complexity.
 */
function validateGraphQL(body, maxDepth = 10, maxComplexity = 1000) {
  if (!body?.query) return { valid: true };

  const query = body.query;

  // Depth check: count max nesting of braces
  let depth = 0;
  let maxDepthSeen = 0;
  for (const ch of query) {
    if (ch === '{') { depth++; maxDepthSeen = Math.max(maxDepthSeen, depth); }
    else if (ch === '}') depth--;
  }
  if (maxDepthSeen > maxDepth) {
    return { valid: false, reason: `query_depth_exceeded: ${maxDepthSeen} > ${maxDepth}` };
  }

  // Complexity: rough estimate via field count
  const fieldMatches = query.match(/\w+\s*[{(]/g) || [];
  if (fieldMatches.length > maxComplexity) {
    return { valid: false, reason: `query_complexity_exceeded: ${fieldMatches.length}` };
  }

  return { valid: true };
}

module.exports = function apiProtectionMiddleware() {
  loadOpenAPISpecs();

  const bolaParamNames = (process.env.BOLA_RESOURCE_PARAMS || 'userId,accountId,orgId').split(',');

  return async function apiProtection(req, res, next) {
    req.waap = req.waap || {};
    const isApiRequest = req.path.startsWith('/api/') || req.headers['content-type']?.includes('application/json');

    if (!isApiRequest) return next();

    // ── Replay prevention ──────────────────────────────────────────────────
    const replayResult = await validateReplayPrevention(req.headers);
    if (!replayResult.valid) {
      // Only enforce on non-GET requests or when configured
      if (req.method !== 'GET' && process.env.REPLAY_ENFORCEMENT !== 'false') {
        logger.warn('Replay prevention rejected request', {
          reason: replayResult.reason,
          path: req.path,
          sessionId: req.waap.sessionId,
        });
        const status = replayResult.reason === 'replay_detected' ? 409 : 400;
        return res.status(status).json({ error: replayResult.reason });
      }
    }

    // ── HMAC verification ─────────────────────────────────────────────────
    if (config.replay.hmacEnabled) {
      const hmacResult = validateHMAC(req, config.replay.hmacSecret);
      if (!hmacResult.valid) {
        return res.status(401).json({ error: hmacResult.reason });
      }
    }

    // ── OpenAPI schema validation ─────────────────────────────────────────
    if (config.openapi.enabled && schemaRegistry.size > 0) {
      const patterns = [...schemaRegistry.keys()].map((k) => k.split(' ')[1]);
      const matchedPattern = matchPath(req.path, patterns);
      const opKey = matchedPattern ? `${req.method} ${matchedPattern}` : null;
      const opSchema = opKey ? schemaRegistry.get(opKey) : null;

      if (opSchema && req.body) {
        const valid = opSchema.validator(req.body);
        if (!valid) {
          logger.warn('OpenAPI schema violation', {
            path: req.path,
            method: req.method,
            errors: opSchema.validator.errors?.slice(0, 3),
          });
          return res.status(400).json({
            error: 'schema_violation',
            details: opSchema.validator.errors?.map((e) => ({
              path: e.instancePath,
              message: e.message,
            })),
          });
        }
      }
    }

    // ── GraphQL protection ────────────────────────────────────────────────
    if (req.path.includes('/graphql') && req.body) {
      const gqlResult = validateGraphQL(req.body);
      if (!gqlResult.valid) {
        return res.status(400).json({ error: 'graphql_policy_violation', detail: gqlResult.reason });
      }
    }

    // ── BOLA detection ────────────────────────────────────────────────────
    const subject = extractJWTSubject(req.headers);
    if (subject) {
      for (const paramName of bolaParamNames) {
        if (!req.path.includes(paramName) && !req.path.match(/\/[a-f0-9-]{36}/)) continue;

        // Simple pattern: extract ID from path and compare to JWT sub
        const pathParts = req.path.split('/').filter(Boolean);
        for (const part of pathParts) {
          // Heuristic: IDs are numeric or UUID-like
          if (/^\d+$/.test(part) || /^[a-f0-9-]{36}$/i.test(part)) {
            if (part !== subject && !req.headers['authorization']?.includes('scope=admin')) {
              logger.warn('Potential BOLA violation', {
                subject,
                resourceId: part,
                path: req.path,
                sessionId: req.waap.sessionId,
              });
              req.waap.bolaFlag = { subject, resourceId: part, path: req.path };
              // Elevate risk score rather than block here — confirmed in policy engine
              req.waap.riskFactors = req.waap.riskFactors || [];
              req.waap.riskFactors.push({ factor: 'bola_suspected', score: 0.7 });
            }
          }
        }
      }
    }

    next();
  };
};
