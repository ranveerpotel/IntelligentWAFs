"""Threat Intelligence integration service."""

import logging
import sys
import os
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from prometheus_fastapi_instrumentator import Instrumentator

sys.path.insert(0, os.path.dirname(__file__))

from config import settings
from feeds.nvd import NVDFeedClient
from feeds.stix_taxii import STIXTAXIIClient
from rule_gen import WAFRuleGenerator
from storage import ThreatIntelStore
from scheduler import FeedScheduler

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format='{"ts":"%(asctime)s","level":"%(levelname)s","name":"%(name)s","msg":"%(message)s"}',
)
logger = logging.getLogger("threat-intel")


@asynccontextmanager
async def lifespan(app: FastAPI):
    store = ThreatIntelStore(settings.redis_url)
    nvd_client = NVDFeedClient(api_key=settings.nvd_api_key, min_cvss=settings.cve_severity_min)
    stix_client = STIXTAXIIClient(
        server_url=settings.taxii_server_url,
        username=settings.taxii_username,
        password=settings.taxii_password,
        collection_ids=settings.taxii_collection_id_list,
    )
    rule_gen = WAFRuleGenerator()
    scheduler = FeedScheduler(store, nvd_client, stix_client, rule_gen, settings.rule_service_url)

    app.state.store = store
    app.state.nvd_client = nvd_client
    app.state.stix_client = stix_client
    app.state.rule_gen = rule_gen
    app.state.scheduler = scheduler

    scheduler.start()
    logger.info("Threat intel service ready")
    yield
    scheduler.stop()


app = FastAPI(
    title="WAAP Threat Intelligence Service",
    version="1.0.0",
    lifespan=lifespan,
)

Instrumentator().instrument(app).expose(app, endpoint="/metrics")


# ── Rules ──────────────────────────────────────────────────────────────────

@app.get("/v1/rules")
def list_rules(active: bool = Query(True)):
    rules = app.state.store.get_active_rules() if active else []
    return {"rules": rules, "count": len(rules)}


@app.get("/v1/rules/{rule_id}")
def get_rule(rule_id: str):
    rule = app.state.store.get_rule(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="rule_not_found")
    return rule


@app.post("/v1/rules/{rule_id}/promote")
def promote_rule(rule_id: str):
    rule = app.state.store.get_rule(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="rule_not_found")
    app.state.store.promote_rule(rule_id)
    return {"status": "promoted", "rule_id": rule_id}


@app.delete("/v1/rules/{rule_id}")
def retire_rule(rule_id: str):
    app.state.store.retire_rule(rule_id)
    return {"status": "retired", "rule_id": rule_id}


# ── CVEs ───────────────────────────────────────────────────────────────────

@app.get("/v1/cves")
def list_cves(
    severity: Optional[str] = Query(None),
    limit: int = Query(50, le=200),
):
    min_cvss = {'CRITICAL': 9.0, 'HIGH': 7.0, 'MEDIUM': 4.0, 'LOW': 0.0}.get(
        severity.upper() if severity else '', 0.0
    )
    cves = app.state.store.get_recent_cves(limit=limit, min_score=min_cvss)
    return {"cves": cves, "count": len(cves)}


# ── IP Reputation ──────────────────────────────────────────────────────────

@app.get("/v1/ip-reputation/{ip}")
def get_ip_reputation(ip: str):
    rep = app.state.store.get_ip_reputation(ip)
    if not rep:
        raise HTTPException(status_code=404, detail="not_found")
    return rep


# ── Feed Management ────────────────────────────────────────────────────────

@app.get("/v1/feeds/status")
def feeds_status():
    return {
        "nvd": {"api_key_configured": app.state.nvd_client.api_key is not None},
        "taxii": {"connected": len(app.state.stix_client._collections) > 0},
    }


@app.post("/v1/feeds/poll")
def poll_feeds():
    nvd_result = app.state.scheduler.poll_nvd_now()
    stix_result = app.state.scheduler.poll_stix_now()
    return {"nvd": nvd_result, "stix": stix_result}


# ── Health ─────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    try:
        app.state.store.client.ping()
        redis_ok = True
    except Exception:
        redis_ok = False
    return JSONResponse({"status": "healthy" if redis_ok else "degraded", "redis": redis_ok})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=settings.port, log_level=settings.log_level.lower())
