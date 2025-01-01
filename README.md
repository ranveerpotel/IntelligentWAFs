# Intelligent WAAP System

A production-ready implementation of an intelligent Web Application and API Protection (WAAP) system, based on the research paper:

> **Enhancing Web Application and API Security Through Intelligent WAFs and Proactive Threat Management**  
> Ranveer Potel — *IJRPETM Vol. 7, Issue 6, November–December 2024*  
> DOI: [10.15662/IJRPETM.2024.0706024](https://doi.org/10.15662/IJRPETM.2024.0706024)

The system moves beyond signature-only WAF enforcement by integrating behavioral ML, OpenAPI schema enforcement, adaptive bot mitigation, automated threat intelligence, and a self-diagnostic policy testing pipeline — all as a deployable microservice architecture.

---

## Architecture

```
                         ┌─────────────────────────────────────────┐
Internet ──────────────▶ │           WAF Proxy  (Node.js)          │
                         │                                         │
                         │  ① Token-bucket rate limiter            │
                         │  ② EWMA behavioral baseline             │
                         │  ③ OpenAPI schema + replay prevention   │
                         │  ④ JA3/LSTM bot scoring + challenges    │
                         │  ⑤ 42-feature LDE → ML risk score      │
                         │  ⑥ Policy decision (block/challenge/✓) │
                         └──────────────┬──────────────────────────┘
                                        │ (allow)
                                        ▼
                                  Backend Origin

         ┌──────────────────┐   ┌──────────────────┐   ┌──────────────────┐
         │   ML Service     │   │  Threat Intel     │   │  Diagnostics     │
         │  (Python/FastAPI)│   │  (Python/FastAPI) │   │  (Node.js)       │
         │                  │   │                   │   │                  │
         │ Transformer LDE  │   │ NVD CVE feed      │   │ Shadow mode      │
         │ XGBoost ensemble │   │ STIX/TAXII feeds  │   │ Policy simulator │
         │ LSTM bot detect  │   │ Auto rule gen     │   │ Rule health mon  │
         │ SHAP attribution │   │ APScheduler       │   │ Retire/promote   │
         └──────────────────┘   └──────────────────┘   └──────────────────┘
                         └──────────────┬──────────────────────────┘
                                        │
                                   ┌────┴────┐
                                   │  Redis  │  ← shared state bus
                                   └─────────┘
```

### Services

| Service | Runtime | Port | Responsibility |
|---------|---------|------|----------------|
| `proxy` | Node.js 20 | 8080 | Reverse proxy + full WAF middleware pipeline |
| `ml-service` | Python 3.11 | 8000 | LDE inference (Transformer + XGBoost) + Bot detector (LSTM) |
| `threat-intel` | Python 3.11 | 8001 | CVE/STIX feed ingestion + automated rule generation |
| `diagnostics` | Node.js 20 | 8002 | Shadow mode testing + policy simulation + rule health |
| `redis` | Redis 7 | 6379 | Session state, nonce cache, rate limits, rules |

---

## Modules

### 1. Logical Detection Engine (LDE)
Two-tier ML ensemble that assigns a risk score ∈ [0,1] to every HTTP request:

- **Tier 1 — Transformer classifier**: 4-layer encoder with 8 attention heads processes the tokenized request (URI + headers + body). Targets CSIC 2010 and CICIDS 2017 training corpora.
- **Tier 2 — XGBoost ensemble**: Gradient-boosted classifier over a 42-feature hand-engineered vector covering syntactic, semantic, contextual, and behavioral dimensions.
- **Ensemble**: `0.55 × transformer_score + 0.45 × xgb_score` (Platt-calibrated).
- **SHAP attribution**: Top-10 contributing features are logged for every blocked request, satisfying audit/compliance explainability requirements.
- **Fallback**: Rule-based scoring when model weights aren't loaded — system is never blind.

### 2. Traffic Analysis Module (TAM)
- Per-endpoint behavioral baseline using Exponentially Weighted Moving Average (α = 0.1)
- Session tracking: request count, error rate, endpoint diversity, inter-request timing std
- Anomaly alert at 3σ above baseline; baseline updates suppressed during active attack periods

### 3. API Protection Layer
- **OpenAPI 3.1 schema enforcement**: Request body, path/query/header parameters validated against loaded specs before application code runs
- **Replay prevention**: `X-Request-Timestamp` (±5 min window) + `X-Request-Nonce` (UUID, atomic Redis SET NX)
- **HMAC signing** (optional): `X-Request-Signature: hmac-sha256=<hex>` covers method + URL + timestamp + nonce + body SHA-256
- **BOLA detection**: JWT sub compared against resource identifiers extracted from path
- **GraphQL protection**: Query depth limit (default 10), complexity budget (default 1000)

### 4. Bot Mitigation Subsystem
Layered detection with progressive cost escalation:

| Layer | Signal | Mechanism |
|-------|--------|-----------|
| Passive fingerprinting | TLS cipher/extension order, HTTP/2 SETTINGS | JA3/JA4-style hashing vs. known-good/bad libraries |
| Behavioral ML | Request sequence features (timing, endpoints, methods) | Bidirectional LSTM with attention over last 20 requests |
| Combined score | `0.4 × fingerprint + 0.6 × LSTM` | — |

Challenge tiers by bot score:

| Score | Action |
|-------|--------|
| < 0.35 | Allow |
| 0.35 – 0.60 | Inline JavaScript execution challenge |
| 0.60 – 0.80 | CAPTCHA redirect |
| > 0.80 | Proof-of-work challenge (browser-native SHA-256) |

### 5. Self-Diagnostics and Policy Validation
- **Shadow mode**: Candidate rules evaluated against live traffic without enforcement; auto-promoted when TPR > 90% and FPR < 5% over ≥ 1,000 requests
- **Policy Simulation Environment (PSE)**: Evaluates rule sets against a three-segment corpus — 30-day production replay, synthetic OWASP attack library, and hand-curated false-positive canary cases
- **Continuous rule health monitoring**: Override rate alerts (> 15%), stale-rule detection (no triggers in 90 days), retirement workflow

### 6. Threat Intelligence Integration
- **NVD CVE feed** (Tier 1): Polled every 2 hours; CVSS ≥ 7.0 filter; HTTP-observable patterns extracted from descriptions
- **STIX/TAXII 2.1** (Tier 2): IP reputation, domain reputation, behavioral attack patterns; hourly cycle
- **Automated rule pipeline**: CVE → HTTP pattern extraction → candidate rule → PSE shadow validation → operator-notified promotion
- **Target**: CVE-to-rule deployment under 4 hours for CVSS ≥ 9.0 (vs. industry average of 15 days)

---

## Quick Start

### Prerequisites
- Docker and Docker Compose v2
- (Optional) NIST NVD API key for higher-rate CVE polling

### 1. Clone and configure

```bash
git clone https://github.com/rpotel/IntelligentWAFS.git
cd IntelligentWAFS
cp .env.example .env
```

Edit `.env`:

```env
BACKEND_URL=http://your-backend:3000   # origin server the WAF protects
REDIS_PASSWORD=your-strong-password
ADMIN_API_KEY=your-admin-key
NVD_API_KEY=                           # optional — get from nvd.nist.gov
```

### 2. Start the stack

```bash
docker compose up --build
```

The WAF proxy is now listening on `http://localhost:8080`. All traffic to your backend should be routed through it.

### 3. Verify

```bash
# Health check
curl http://localhost:8080/health

# Expected:
# {"status":"healthy","checks":{"redis":"ok","ml_service":"healthy","threat_intel":"healthy"}}
```

---

## Configuration

All configuration is via environment variables. Key proxy settings:

| Variable | Default | Description |
|----------|---------|-------------|
| `BACKEND_URL` | — | **Required.** Origin server URL |
| `BLOCK_THRESHOLD` | `0.80` | Risk score above which requests are blocked |
| `CHALLENGE_THRESHOLD` | `0.60` | Risk score above which bot challenge is served |
| `ML_THRESHOLD` | `0.30` | Risk score above which full ML inference is triggered |
| `RATE_LIMIT_RPM` | `600` | Max requests per minute per client IP |
| `REPLAY_WINDOW_SECS` | `300` | Nonce validity window in seconds |
| `HMAC_ENABLED` | `false` | Enable HMAC request signature enforcement |
| `OPENAPI_VALIDATION_ENABLED` | `true` | Enable OpenAPI schema enforcement |
| `OPENAPI_SPECS_DIR` | `/etc/waap/openapi` | Directory of OpenAPI 3.1 JSON spec files |
| `ADMIN_API_KEY` | — | **Required.** Key for `/health`, `/metrics`, `/admin/*` |

See [`docs/technical_design.md`](docs/technical_design.md) for the full environment variable reference across all services.

---

## Adding OpenAPI Specs

Place JSON-format OpenAPI 3.1 spec files in the `openapi_specs` Docker volume (mounted at `/etc/waap/openapi` inside the proxy container). The proxy loads them at startup and validates every matching API request against the schema.

```bash
# Copy a spec into the running container
docker cp my-api-spec.json $(docker compose ps -q proxy):/etc/waap/openapi/my-api.json

# Trigger a reload without restarting
curl -X POST http://localhost:8080/admin/rules/reload \
  -H "X-Admin-Key: your-admin-key"
```

---

## ML Model Training

The ML service starts in **rule-based fallback mode** when no trained model weights are present. To train:

1. Prepare labeled datasets:
   - [CSIC 2010 HTTP Dataset](https://www.isi.csic.es/dataset/)
   - [CICIDS 2017](https://www.unb.ca/cic/datasets/ids-2017.html)

2. Mount the datasets and trigger training:

```bash
# Place model weights in the ml_models volume
docker cp transformer.pt $(docker compose ps -q ml-service):/models/
docker cp xgb.json $(docker compose ps -q ml-service):/models/
docker cp bot_detector.pt $(docker compose ps -q ml-service):/models/

# Restart to load new weights
docker compose restart ml-service
```

Model architecture specs are in [`ml-service/src/models/lde.py`](ml-service/src/models/lde.py) and [`ml-service/src/models/bot_detector.py`](ml-service/src/models/bot_detector.py).

---

## Admin API Reference

All admin endpoints require the `X-Admin-Key` header.

```bash
# Reload WAF rules from threat intel service
POST /admin/rules/reload

# Prometheus metrics
GET /metrics

# Enqueue a rule for shadow mode testing
POST http://localhost:8002/v1/shadow/enqueue
{"rule_id": "rule_abc123"}

# Check shadow mode stats for a rule
GET http://localhost:8002/v1/shadow/rule_abc123/stats

# Promote a shadow rule to active
POST http://localhost:8002/v1/shadow/rule_abc123/promote

# Run a policy simulation
POST http://localhost:8002/v1/simulate
{"rules": [{"id": "r1", "pattern": "(?:union.*select)", "attack_class": "sqli"}]}

# Poll CVE and STIX feeds immediately
POST http://localhost:8001/v1/feeds/poll

# View recent high-severity CVEs
GET http://localhost:8001/v1/cves?severity=CRITICAL&limit=20

# Check IP reputation
GET http://localhost:8001/v1/ip-reputation/1.2.3.4
```

---

## Performance Targets

| Metric | Conventional WAF | This System |
|--------|-----------------|-------------|
| Median inspection latency | 8–12 ms | < 5 ms |
| P99 inspection latency | 40–70 ms | < 20 ms |
| Throughput (rps/node) | 5,000–10,000 | > 20,000 |
| False positive rate | 15–25% | < 3% |
| Zero-day detection latency | N/A | < 60 min |
| CVE-to-rule (CVSS ≥ 9.0) | ~15 days | < 4 hours |

The tiered inspection architecture ensures that full ML inference (the most expensive operation at ~6–10 ms) is only triggered for the ~15–25% of requests that exceed the fast-rule risk threshold.

---

## Project Structure

```
.
├── proxy/                      # Node.js WAF reverse proxy
│   └── src/
│       ├── index.js            # Entry point, middleware chain, proxy setup
│       ├── config.js           # Environment-based configuration
│       ├── middleware/
│       │   ├── rateLimit.js        # Redis Lua token bucket
│       │   ├── trafficAnalyzer.js  # EWMA baselining, session tracking
│       │   ├── apiProtection.js    # OpenAPI + replay prevention + BOLA
│       │   ├── botMitigation.js    # JA3 + LSTM bot scoring + challenges
│       │   └── requestInspect.js   # Feature extraction → LDE → policy decision
│       ├── services/
│       │   ├── redis.js
│       │   ├── mlClient.js
│       │   └── threatIntelClient.js
│       └── utils/
│           ├── featureExtractor.js # 42-feature vector extraction
│           ├── ja3.js              # TLS/HTTP2 passive fingerprinting
│           ├── nonceManager.js     # Nonce + HMAC validation
│           ├── logger.js
│           └── metrics.js          # Prometheus counters/histograms
│
├── ml-service/                 # Python ML inference service
│   └── src/
│       ├── main.py             # FastAPI app
│       ├── models/
│       │   ├── lde.py              # Transformer + XGBoost ensemble
│       │   ├── bot_detector.py     # Bidirectional LSTM
│       │   └── feature_extractor.py
│       └── api/
│           ├── routes.py
│           └── schemas.py
│
├── threat-intel/               # Python threat intelligence service
│   └── src/
│       ├── main.py             # FastAPI app
│       ├── feeds/
│       │   ├── nvd.py              # NIST NVD CVE feed client
│       │   └── stix_taxii.py       # STIX/TAXII 2.1 client
│       ├── rule_gen.py         # CVE → WAF rule + ModSecurity export
│       ├── scheduler.py        # APScheduler feed polling jobs
│       └── storage.py          # Redis storage layer
│
├── diagnostics/                # Node.js self-diagnostics service
│   └── src/
│       ├── index.js            # Express app + admin API
│       ├── shadowMode.js       # Redis pub/sub shadow evaluation
│       ├── policySimulator.js  # PSE corpus simulation
│       └── ruleMonitor.js      # Rule health + retirement workflow
│
├── docs/
│   └── technical_design.md     # Full technical design document
├── docker-compose.yml
└── .env.example
```

---

## Security Notes

- All inter-service communication is on an isolated internal Docker network (`waap-internal`); only the proxy is exposed publicly.
- Redis requires authentication (`REDIS_PASSWORD`); the `CONFIG` and `DEBUG` commands are not exposed.
- ML model weights are integrity-checked at startup; a tampered checkpoint is rejected before inference begins.
- SHAP explanations for blocked requests are logged (not returned to clients) to support audit and compliance workflows.
- No PII is included in shadow-mode traffic samples or threat intelligence contributions.

---

## Reference

```bibtex
@article{potel2024waap,
  title   = {Enhancing Web Application and API Security Through
             Intelligent WAFs and Proactive Threat Management},
  author  = {Potel, Ranveer},
  journal = {International Journal of Research Publications in Engineering,
             Technology and Management (IJRPETM)},
  volume  = {7},
  number  = {6},
  pages   = {11641--11650},
  year    = {2024},
  doi     = {10.15662/IJRPETM.2024.0706024}
}
```

---

## License

MIT
