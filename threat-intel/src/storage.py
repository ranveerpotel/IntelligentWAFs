"""Redis storage layer for threat intelligence data."""

import json
import logging
import time
from typing import Optional

import redis

logger = logging.getLogger(__name__)

RULE_TTL = None        # rules persist indefinitely
IP_REP_TTL = 3600      # 1 hour
CVE_TTL = 86400        # 24 hours


class ThreatIntelStore:
    def __init__(self, redis_url: str):
        self.client = redis.from_url(redis_url, decode_responses=True)

    # ── Rules ──────────────────────────────────────────────────────────────

    def save_rule(self, rule: dict):
        rule_id = rule['id']
        flat = {k: json.dumps(v) if isinstance(v, (list, dict)) else str(v) for k, v in rule.items()}
        self.client.hmset(f"rule:{rule_id}", flat)
        if rule.get('status') == 'active':
            self.client.sadd('rules:active', rule_id)
        elif rule.get('status') == 'shadow':
            self.client.sadd('rules:shadow', rule_id)

    def promote_rule(self, rule_id: str):
        self.client.hset(f"rule:{rule_id}", 'status', 'active')
        self.client.hset(f"rule:{rule_id}", 'promoted_at', int(time.time()))
        self.client.srem('rules:shadow', rule_id)
        self.client.sadd('rules:active', rule_id)
        logger.info(f"Rule promoted to active: {rule_id}")

    def retire_rule(self, rule_id: str):
        self.client.hset(f"rule:{rule_id}", 'status', 'retired')
        self.client.srem('rules:active', rule_id)
        self.client.srem('rules:shadow', rule_id)
        self.client.sadd('rules:retired', rule_id)
        logger.info(f"Rule retired: {rule_id}")

    def get_rule(self, rule_id: str) -> Optional[dict]:
        data = self.client.hgetall(f"rule:{rule_id}")
        if not data:
            return None
        for k, v in data.items():
            try:
                data[k] = json.loads(v)
            except (json.JSONDecodeError, TypeError):
                pass
        return data

    def get_active_rules(self) -> list[dict]:
        rule_ids = self.client.smembers('rules:active')
        rules = []
        for rid in rule_ids:
            rule = self.get_rule(rid)
            if rule:
                rules.append(rule)
        return rules

    def rule_exists(self, rule_id: str) -> bool:
        return self.client.exists(f"rule:{rule_id}") > 0

    # ── IP Reputation ──────────────────────────────────────────────────────

    def save_ip_reputation(self, ip: str, score: float, source: str, tags: list[str]):
        self.client.hset(f"ti:ip_rep:{ip}", mapping={
            'score': score,
            'source': source,
            'tags': json.dumps(tags),
            'updated_at': int(time.time()),
        })
        self.client.expire(f"ti:ip_rep:{ip}", IP_REP_TTL)

    def get_ip_reputation(self, ip: str) -> Optional[dict]:
        data = self.client.hgetall(f"ti:ip_rep:{ip}")
        if not data:
            return None
        return {
            'ip': ip,
            'score': float(data.get('score', 0)),
            'source': data.get('source', ''),
            'tags': json.loads(data.get('tags', '[]')),
        }

    def save_ip_reputation_bulk(self, indicators: list[dict]):
        pipe = self.client.pipeline()
        for ind in indicators:
            ip = ind.get('ip')
            if not ip:
                continue
            pipe.hset(f"ti:ip_rep:{ip}", mapping={
                'score': ind.get('score', 0.8),
                'source': ind.get('source', 'unknown'),
                'tags': json.dumps(ind.get('tags', [])),
                'updated_at': int(time.time()),
            })
            pipe.expire(f"ti:ip_rep:{ip}", IP_REP_TTL)
        pipe.execute()
        logger.info(f"Saved {len(indicators)} IP reputation indicators")

    # ── CVEs ───────────────────────────────────────────────────────────────

    def save_cve(self, cve: dict):
        cve_id = cve['cve_id']
        self.client.hset(f"ti:cve:{cve_id}", mapping={
            'data': json.dumps(cve),
            'ingested_at': int(time.time()),
        })
        self.client.expire(f"ti:cve:{cve_id}", CVE_TTL)
        # Add to sorted set scored by CVSS for quick top-N queries
        self.client.zadd('ti:cves:recent', {cve_id: cve.get('cvss_score', 0)})
        self.client.zremrangebyrank('ti:cves:recent', 0, -501)  # Keep top 500

    def get_recent_cves(self, limit: int = 50, min_score: float = 0) -> list[dict]:
        cve_ids = self.client.zrevrangebyscore('ti:cves:recent', 10, min_score, start=0, num=limit)
        results = []
        for cid in cve_ids:
            raw = self.client.hget(f"ti:cve:{cid}", 'data')
            if raw:
                try:
                    results.append(json.loads(raw))
                except json.JSONDecodeError:
                    pass
        return results

    def cve_processed(self, cve_id: str) -> bool:
        return self.client.exists(f"ti:cve:{cve_id}") > 0
