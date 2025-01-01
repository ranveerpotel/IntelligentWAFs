# Intelligent WAAP System — Technical Design Document

**Author:** Ranveer Potel  
**Version:** 1.0  
**Date:** 2026-05-13  
**Reference Paper:** *Enhancing Web Application and API Security Through Intelligent WAFs and Proactive Threat Management*, IJRPETM Vol. 7 Issue 6, 2024

---

## 1. System Overview

The Intelligent Web Application and API Protection (WAAP) system implements the conceptual framework described in the reference paper as a deployable, production-ready microservice architecture. It replaces signature-only WAF enforcement with a multi-layered, ML-augmented protection pipeline that provides:

- Zero-day detection via behavioral baselining and transformer-based traffic classification
- API semantic enforcement via OpenAPI schema validation
- Multi-modal bot mitigation with adaptive challenge-response
- Automated threat intelligence integration with sub-4-hour CVE-to-rule deployment
- Self-diagnostic policy simulation preventing production disruptions from untested rule changes

---

## 2. Architecture

### 2.1 High-Level Data Flow

```
Client Request
      │
      ▼
┌─────────────────────────────────────────────────┐
│                  WAF PROXY (Node.js)            │
│                                                 │
│  ① Rate Limiter (token bucket, Redis-backed)   │
│        │                                        │
│  ② Traffic Analyzer (behavioral baselining)    │
│        │                                        │
│  ③ API Protection (OpenAPI + replay + BOLA)    │
│        │                                        │
│  ④ Bot Mitigation (JA3 + behavioral scoring)   │
│        │                                        │
│  ⑤ Request Inspector → ML Service (LDE score) │
│        │                                        │
│  ⑥ Policy Decision Engine                      │
│        │                                        │
│   [Block / Challenge / Allow]                   │
└─────────────────────────────────────────────────┘
      │
      ▼ (Allow path)
┌─────────────────────┐
│   Backend Origin    │
└─────────────────────┘

       ┌────────────────────────┐
       │  ML Service (Python)   │
       │  LDE + Bot Detector    │
       └────────────────────────┘

       ┌────────────────────────┐
       │  Threat Intel Service  │
       │  NVD + STIX/TAXII      │
       └────────────────────────┘

       ┌────────────────────────┐
       │  Diagnostics Service   │
       │  Shadow Mode + PSE     │
       └────────────────────────┘

       ┌─────────────┐
       │    Redis    │  ← shared state bus
       └─────────────┘
```

### 2.2 Service Inventory

| Service | Runtime | Port | Responsibility |
|---------|---------|------|----------------|
| `proxy` | Node.js 20 | 8080 | Reverse proxy, all middleware enforcement |
| `ml-service` | Python 3.11 | 8000 | LDE inference, bot scoring |
| `threat-intel` | Python 3.11 | 8001 | CVE/STIX ingestion, rule generation |
| `diagnostics` | Node.js 20 | 8002 | Shadow mode, policy simulation, rule monitoring |
| `redis` | Redis 7 | 6379 | Session state, nonce cache, rate limiting, rules |

---

## 3. Module Specifications

### 3.1 Logical Detection Engine (LDE)

**Location:** `ml-service/src/models/lde.py`

**Purpose:** Assign a risk score ∈ [0,1] to each HTTP request using a two-tier ML ensemble.

**Tier 1 — Transformer Classifier:**
- Input: tokenized HTTP request (URI + headers + body, truncated to 512 tokens)
- Architecture: 4-layer transformer encoder with 8 attention heads, 256 hidden dims
- Output: per-class logits for {benign, sqli, xss, cmdi, path_traversal, xxe, other_anomaly}
- Training dataset targets: CSIC 2010, CICIDS 2017 (augmented with synthetic evasion variants)
- Inference latency target: < 8ms on CPU (quantized INT8 weights)

**Tier 2 — Gradient-Boosted Ensemble (XGBoost):**
- Input: 42 hand-engineered features (see Feature Vector specification below)
- Output: risk probability per attack category
- Advantage: interpretable via SHAP values for audit/compliance use cases

**Ensemble Combination:**
```
final_score = 0.55 * transformer_score + 0.45 * xgb_score
```
Weights are calibrated via Platt scaling on a held-out validation corpus.

**Feature Vector (42 features):**

| # | Feature | Type | Description |
|---|---------|------|-------------|
| 1-3 | uri_length, uri_entropy, uri_depth | float | URI structural properties |
| 4-6 | param_count, param_avg_length, param_max_length | float | Query parameter stats |
| 7-9 | body_length, body_entropy, body_content_type_match | float | Request body properties |
| 10-12 | header_count, has_unusual_headers, host_matches_origin | bool/float | Header analysis |
| 13-15 | sqli_keyword_score, xss_pattern_score, cmdi_pattern_score | float | Lexical pattern scores |
| 16-18 | path_traversal_score, xxe_indicator_score, encoding_depth | float | Specific attack indicators |
| 19-21 | request_rate_1m, request_rate_5m, request_rate_15m | float | Request rate per client |
| 22-24 | unique_endpoints_1h, param_variation_score, method_distribution | float | Behavioral diversity |
| 25-27 | session_age_s, requests_in_session, session_error_rate | float | Session context |
| 28-30 | geo_risk_score, asn_reputation, is_tor_exit | float | Network reputation |
| 31-33 | http_version, tls_version_numeric, cipher_strength | float | Protocol properties |
| 34-36 | time_since_last_request, inter_request_std, request_burst | float | Timing analysis |
| 37-39 | response_code_diversity_1h, auth_failure_rate, bot_score | float | Historical signals |
| 40-42 | content_length_anomaly, accept_entropy, referer_consistency | float | Header semantic checks |

### 3.2 Traffic Analysis Module (TAM)

**Location:** `proxy/src/middleware/trafficAnalyzer.js`

**Behavioral Baseline:**
- Maintained per-endpoint using Exponentially Weighted Moving Average (EWMA)
- α = 0.1 (slow decay; resistant to short-term spikes from legitimate load)
- Stored in Redis as `baseline:{method}:{path_hash}` with fields `{mean, variance, last_update}`
- Anomaly threshold: 3σ above baseline triggers elevated inspection
- Baseline update suppressed during active attack periods (detection feedback)

**Session Tracking:**
- Session ID derived from `X-Session-Id` header, JWT sub claim, or IP+UA hash fallback
- Session state: request count, error rate, endpoint diversity, first-seen, last-seen
- TTL: 30 minutes from last activity

### 3.3 API Protection Layer

**Location:** `proxy/src/middleware/apiProtection.js`

**OpenAPI Schema Enforcement:**
- OpenAPI 3.1 spec loaded at startup per protected API from `OPENAPI_SPECS_DIR`
- Validation: request body schema, path/query/header parameter types, required fields
- Rejection: 400 with structured error detail before request reaches application
- GraphQL: depth limit (default 10), complexity budget (default 1000), field-level auth enforcement

**Replay Attack Prevention:**
- Required headers: `X-Request-Timestamp` (ISO 8601, ± 5 minute validity window), `X-Request-Nonce` (UUID v4)
- Nonce stored in Redis SET `nonce:{value}` with TTL = timestamp validity window
- Replay detected: 409 Conflict response
- HMAC verification (optional, enabled via config): `X-Request-Signature: hmac-sha256=<hex>`

**BOLA Detection:**
- JWT sub claim extracted from Authorization header
- Resource identifier extracted from configured path parameters (e.g., `/users/{userId}/`)
- Policy check: sub must match userId or have admin scope; otherwise 403

### 3.4 Bot Mitigation Subsystem

**Location:** `proxy/src/middleware/botMitigation.js`, `ml-service/src/models/bot_detector.py`

**Layer 1 — TLS/HTTP2 Passive Fingerprinting (proxy):**
- JA3 hash from TLS cipher suites, extensions, elliptic curves (when raw TLS available)
- HTTP/2 SETTINGS frame fingerprint: HEADER_TABLE_SIZE, ENABLE_PUSH, INITIAL_WINDOW_SIZE ordering
- Known-bot library lookup (malicious) vs. known-good-browser library (whitelist)
- Suspicious: JA3 not in either library → elevated risk score

**Layer 2 — Behavioral ML (ml-service):**
- LSTM model processing request sequence features (inter-request timing, endpoint patterns)
- Input: last 20 requests in session as feature sequence
- Output: bot probability ∈ [0,1]
- Combined with passive fingerprint confidence: `bot_score = 0.4*fp_score + 0.6*lstm_score`

**Challenge-Response Tiers (bot_score threshold → action):**
| Score | Action |
|-------|--------|
| < 0.35 | Allow |
| 0.35–0.60 | JavaScript execution challenge (inline) |
| 0.60–0.80 | CAPTCHA challenge redirect |
| > 0.80 | Proof-of-work challenge (computationally expensive for bots) |

### 3.5 Self-Diagnostics and Policy Validation

**Location:** `diagnostics/src/`

**Shadow Mode:**
- Candidate rules flagged via Redis list `shadow_queue`
- All live traffic evaluated against candidate rules without enforcement
- Shadow stats accumulated: `shadow:{ruleId}:{window}` → {tp, fp, fn, tn}
- After 1h shadow period with ≥ 1000 requests: auto-report generated
- Promotion criteria: TPR > 0.90, FPR < 0.05

**Policy Simulation Sandbox (PSE):**
- Corpus: 30-day rolling production traffic sample (PII-stripped) + synthetic attack library + canary edge cases
- Evaluation: detection rate, FPR, regression on canary set, estimated latency delta
- Triggered via `POST /simulate` with candidate rule set payload
- Returns structured report: pass/fail per criterion + diagnostic detail

**Continuous Rule Monitoring:**
- Per-rule metrics in Redis: `rule_stats:{ruleId}` → {daily_triggers, block_rate, override_rate, last_triggered}
- Override rate proxy: 403 responses followed by manual analyst `X-Override: true` header
- Alert: override_rate > 15% for 3 consecutive days → auto-flag for review
- Stale rule: no triggers in 90 days → auto-archive candidate

### 3.6 Threat Intelligence Integration Module (TIIM)

**Location:** `threat-intel/src/`

**Source Hierarchy:**
| Tier | Source | Update Interval | Protocol |
|------|--------|----------------|----------|
| 1 | NVD CVE Feed (NIST) | 2 hours | HTTPS/JSON |
| 2 | Commercial IP Reputation | 1 hour | STIX/TAXII 2.1 |
| 3 | MISP Community | 4 hours | STIX/TAXII 2.1 |

**Automated Rule Generation Pipeline:**
1. New CVE ingested → severity filter (CVSS ≥ 7.0 for priority processing)
2. NLP extraction of HTTP-observable exploitation characteristics from CVE description
3. Candidate rule generated in ModSecurity-compatible + internal format
4. Auto-submitted to PSE shadow mode for validation
5. Shadow validation pass → auto-promoted with operator notification
6. Target: CVE-to-rule deployment ≤ 4 hours for CVSS ≥ 9.0

---

## 4. API Contracts

### 4.1 ML Service API (`http://ml-service:8000`)

```
POST /v1/detect
Body: DetectionRequest
Returns: DetectionResponse

POST /v1/bot-score
Body: BotScoreRequest
Returns: BotScoreResponse

POST /v1/train/trigger
Body: TrainRequest
Returns: TrainJobResponse

GET  /v1/models/status
Returns: ModelStatusResponse

GET  /health
GET  /metrics
```

**DetectionRequest:**
```json
{
  "request_id": "uuid",
  "method": "POST",
  "uri": "/api/users/123",
  "headers": {"Content-Type": "application/json", "...": "..."},
  "body_b64": "<base64-encoded body>",
  "client_features": {
    "ip": "1.2.3.4",
    "session_id": "sess_abc",
    "request_rate_1m": 12.5,
    "session_age_s": 340,
    "geo_risk_score": 0.1
  }
}
```

**DetectionResponse:**
```json
{
  "request_id": "uuid",
  "risk_score": 0.87,
  "confidence": 0.92,
  "attack_class": "sqli",
  "attack_probability": {"sqli": 0.82, "xss": 0.04, "benign": 0.13},
  "shap_features": [{"feature": "sqli_keyword_score", "value": 0.94, "contribution": 0.31}],
  "inference_ms": 6.2
}
```

### 4.2 Threat Intel Service API (`http://threat-intel:8001`)

```
GET  /v1/rules?active=true&format=internal
POST /v1/rules
GET  /v1/rules/{ruleId}
DELETE /v1/rules/{ruleId}

GET  /v1/cves?severity=HIGH&limit=50
GET  /v1/feeds/status
POST /v1/feeds/poll

GET  /v1/ip-reputation/{ip}
POST /v1/indicators/bulk-check

GET  /health
GET  /metrics
```

### 4.3 Diagnostics Service API (`http://diagnostics:8002`)

```
POST /v1/shadow/enqueue        # Submit rule for shadow testing
GET  /v1/shadow/{ruleId}/stats # Shadow mode performance stats
POST /v1/shadow/{ruleId}/promote

POST /v1/simulate              # Run policy simulation against corpus
GET  /v1/simulate/{jobId}      # Poll simulation job result

GET  /v1/rules/health          # All rule health metrics
GET  /v1/rules/{ruleId}/health # Single rule health
POST /v1/rules/{ruleId}/retire

GET  /health
GET  /metrics
```

---

## 5. Redis Key Schema

| Key Pattern | Type | TTL | Purpose |
|------------|------|-----|---------|
| `nonce:{value}` | STRING | 300s | Replay prevention nonce cache |
| `session:{id}` | HASH | 1800s | Session state |
| `rate:{clientId}:{window}` | STRING | per window | Token bucket rate limit |
| `baseline:{method}:{pathHash}` | HASH | 86400s | EWMA behavioral baseline |
| `reputation:{ip}` | HASH | 3600s | IP reputation cache |
| `rule:{ruleId}` | HASH | persistent | WAF rule definition |
| `rules:active` | SET | persistent | Active rule ID set |
| `rule_stats:{ruleId}` | HASH | persistent | Rule effectiveness metrics |
| `shadow_queue` | LIST | persistent | Rules pending shadow evaluation |
| `shadow_stats:{ruleId}:{window}` | HASH | 86400s | Shadow mode TP/FP counters |
| `ti:cves:recent` | SORTED SET | 86400s | Recent CVEs by CVSS score |
| `ti:ip_rep:{ip}` | HASH | 3600s | IP reputation from TI feeds |
| `bot_fp:{ja3Hash}` | HASH | 3600s | JA3 fingerprint lookup cache |

---

## 6. Performance Architecture

### 6.1 Tiered Inspection

```
All requests → Tier 1: Rate limit + IP block (< 0.5ms)
                    │
              Tier 2: Schema validation + nonce check (< 1ms)
                    │
              Tier 3: JA3 + bot fingerprint lookup (< 1.5ms)
                    │
              Tier 4: Behavioral baseline check (< 2ms)
                    │
              If any tier score > 0.6 → Tier 5: Full ML inference (6-10ms)
              Else → allow with lightweight logging
```

Full ML inference applies to ~15–25% of traffic (tier 4 elevated-risk subset).

### 6.2 Targets vs. Baseline

| Metric | Baseline WAF | Target |
|--------|-------------|--------|
| Median latency | 8–12ms | < 5ms |
| P99 latency | 40–70ms | < 20ms |
| Throughput (rps/node) | 5,000–10,000 | > 20,000 |
| False positive rate | 15–25% | < 3% |
| Zero-day detection latency | N/A | < 60min |
| CVE-to-rule (CVSS≥9) | 15 days | < 4 hours |

### 6.3 Horizontal Scaling

- Proxy nodes are stateless (all state in Redis)
- Auto-scale on inspection queue depth > 500 (not CPU)
- Redis Cluster for session state HA
- ML service scales independently (GPU-enabled nodes for training)

---

## 7. Security Considerations

- All inter-service communication within Docker network (not exposed externally)
- Proxy admin endpoints protected by API key (`X-Admin-Key` header)
- Redis AUTH required; no `CONFIG` or `DEBUG` commands exposed
- ML model weights stored with integrity checksums; tampering detected at startup
- SHAP explanations logged for all blocks in regulated environments (HIPAA/PCI context)
- PII stripping applied before any traffic is written to simulation corpus
- Threat intel contribution to shared feeds: anonymized indicators only, operator-controlled

---

## 8. Deployment

### 8.1 Docker Compose (development/staging)
See `docker-compose.yml` for full service definitions.

### 8.2 Production Kubernetes Deployment
- Each service: Deployment + HorizontalPodAutoscaler
- Redis: Redis Operator (Sentinel or Cluster mode)
- ML service: separate node pool (GPU optional)
- Proxy: DaemonSet or Deployment with PodAntiAffinity
- Secrets: Kubernetes Secrets (prefer external secrets manager in prod)

### 8.3 Environment Variables

**Proxy:**
```
BACKEND_URL           Origin server URL
REDIS_URL             Redis connection string
ML_SERVICE_URL        ML service base URL
THREAT_INTEL_URL      Threat intel service URL
DIAGNOSTICS_URL       Diagnostics service URL
OPENAPI_SPECS_DIR     Directory of OpenAPI spec files
RATE_LIMIT_RPM        Requests per minute per client (default: 600)
REPLAY_WINDOW_SECS    Nonce validity window (default: 300)
BLOCK_THRESHOLD       Risk score to block (default: 0.80)
CHALLENGE_THRESHOLD   Risk score to challenge (default: 0.60)
ML_THRESHOLD          Risk score to trigger ML (default: 0.30)
ADMIN_API_KEY         Admin endpoint API key
PORT                  Proxy listen port (default: 8080)
```

**ML Service:**
```
REDIS_URL             Redis connection string
MODEL_DIR             Path to model weights directory
TRANSFORMER_MODEL     Transformer checkpoint name
XGB_MODEL             XGBoost model file
LOG_LEVEL             Logging level
PORT                  Service port (default: 8000)
```

**Threat Intel:**
```
REDIS_URL             Redis connection string
NVD_API_KEY           NIST NVD API key
TAXII_SERVER_URL      TAXII 2.1 server URL
TAXII_USERNAME        TAXII credentials
TAXII_PASSWORD        TAXII credentials
CVE_SEVERITY_MIN      Minimum CVSS score to process (default: 7.0)
RULE_SERVICE_URL      Proxy rule reload endpoint
PORT                  Service port (default: 8001)
```

---

## 9. Evaluation Framework

Following the paper's Section VIII, deployed system validation uses:

- **Known Attack TPR** > 99% on CSIC 2010 / CICIDS 2017 corpora
- **Zero-Day TPR** > 80% on held-out novel attack samples
- **FPR** < 3% on representative legitimate traffic corpus
- **API Semantic Violation Recall** > 97% on synthetic API attack corpus
- **Bot Detection F1** > 0.95 on labeled bot/human session dataset
- **Evasion Resistance TPR** > 90% under encoded payload corpus

Statistical testing: paired t-test on detection rates, Wilcoxon signed-rank on latency distributions vs. baseline WAF deployment.
