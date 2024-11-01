"""
APScheduler-based feed polling scheduler.
Manages periodic ingestion of NVD CVE feed and STIX/TAXII indicators.
"""

import logging
import time
from datetime import datetime, timezone

from apscheduler.schedulers.background import BackgroundScheduler

from feeds.nvd import NVDFeedClient
from feeds.stix_taxii import STIXTAXIIClient
from rule_gen import WAFRuleGenerator
from storage import ThreatIntelStore

logger = logging.getLogger(__name__)


class FeedScheduler:
    def __init__(self, store: ThreatIntelStore, nvd_client: NVDFeedClient,
                 stix_client: STIXTAXIIClient, rule_gen: WAFRuleGenerator,
                 rule_service_url: str = ""):
        self.store = store
        self.nvd_client = nvd_client
        self.stix_client = stix_client
        self.rule_gen = rule_gen
        self.rule_service_url = rule_service_url
        self._scheduler = BackgroundScheduler(timezone='UTC')
        self._last_taxii_fetch: str = datetime.now(timezone.utc).isoformat()

    def start(self):
        # NVD: poll every 2 hours
        self._scheduler.add_job(self._poll_nvd, 'interval', hours=2,
                                 id='nvd_poll', next_run_time=datetime.now(timezone.utc))
        # STIX/TAXII: poll every hour
        self._scheduler.add_job(self._poll_stix, 'interval', hours=1,
                                 id='stix_poll', next_run_time=datetime.now(timezone.utc))
        # Rule health check: every 6 hours
        self._scheduler.add_job(self._check_rule_health, 'interval', hours=6, id='rule_health')
        self._scheduler.start()
        logger.info("Feed scheduler started")

    def stop(self):
        self._scheduler.shutdown(wait=False)

    def poll_nvd_now(self) -> dict:
        return self._poll_nvd()

    def poll_stix_now(self) -> dict:
        return self._poll_stix()

    def _poll_nvd(self) -> dict:
        logger.info("Polling NVD CVE feed...")
        start = time.time()
        try:
            cves = self.nvd_client.fetch_recent(hours_back=3)  # slight overlap for reliability
            new_count = 0
            rules_generated = 0

            for cve in cves:
                cve_id = cve['cve_id']
                if self.store.cve_processed(cve_id):
                    continue

                self.store.save_cve(cve)
                new_count += 1

                # Generate WAF rules if CVE has HTTP-observable characteristics
                if cve.get('has_http_observable') or cve.get('cvss_score', 0) >= 9.0:
                    rules = self.rule_gen.generate_rules_from_cve(cve)
                    for rule in rules:
                        if not self.store.rule_exists(rule['id']):
                            self.store.save_rule(rule)
                            rules_generated += 1
                            logger.info(f"New rule in shadow mode: {rule['id']} ({cve_id})")

            elapsed = time.time() - start
            result = {'new_cves': new_count, 'rules_generated': rules_generated, 'elapsed_s': round(elapsed, 2)}
            logger.info(f"NVD poll complete: {result}")
            return result

        except Exception as e:
            logger.error(f"NVD poll failed: {e}", exc_info=True)
            return {'error': str(e)}

    def _poll_stix(self) -> dict:
        logger.info("Polling STIX/TAXII feeds...")
        try:
            indicators = self.stix_client.fetch_indicators(added_after=self._last_taxii_fetch)
            self._last_taxii_fetch = datetime.now(timezone.utc).isoformat()

            ip_indicators = self.stix_client.extract_ip_indicators(indicators)
            if ip_indicators:
                self.store.save_ip_reputation_bulk(ip_indicators)

            result = {'total_indicators': len(indicators), 'ip_indicators': len(ip_indicators)}
            logger.info(f"STIX poll complete: {result}")
            return result

        except Exception as e:
            logger.error(f"STIX poll failed: {e}", exc_info=True)
            return {'error': str(e)}

    def _check_rule_health(self):
        """Archives shadow rules that have been pending for > 24 hours without promotion."""
        active_rules = self.store.get_active_rules()
        for rule in active_rules:
            # Retire auto-generated rules that are > 90 days old and never triggered
            created_at = int(rule.get('created_at', 0))
            age_days = (time.time() - created_at) / 86400
            daily_triggers = int(rule.get('daily_triggers', 0))
            if rule.get('auto_generated') and age_days > 90 and daily_triggers == 0:
                logger.info(f"Retiring stale auto-rule: {rule['id']} (age={age_days:.0f}d, triggers=0)")
                self.store.retire_rule(rule['id'])
