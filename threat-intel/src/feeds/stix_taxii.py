"""
STIX/TAXII 2.1 threat intelligence feed client.
Subscribes to IP reputation, domain reputation, and behavioral indicator collections.
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)

try:
    from taxii2client.v21 import Server, Collection
    from stix2 import parse as stix_parse
    TAXII_AVAILABLE = True
except ImportError:
    TAXII_AVAILABLE = False
    logger.warning("taxii2-client not installed, STIX/TAXII feeds disabled")


class STIXTAXIIClient:
    def __init__(
        self,
        server_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        collection_ids: Optional[list[str]] = None,
    ):
        self.server_url = server_url
        self.username = username
        self.password = password
        self.collection_ids = collection_ids or []
        self._server = None
        self._collections: list[Collection] = []

        if TAXII_AVAILABLE and server_url:
            self._connect()

    def _connect(self):
        try:
            auth = (self.username, self.password) if self.username else None
            self._server = Server(self.server_url, user=auth[0] if auth else None,
                                  password=auth[1] if auth else None)
            api_root = self._server.api_roots[0]

            for coll in api_root.collections:
                if not self.collection_ids or coll.id in self.collection_ids:
                    self._collections.append(coll)

            logger.info(f"TAXII connected: {len(self._collections)} collections")
        except Exception as e:
            logger.error(f"TAXII connection failed: {e}")

    def fetch_indicators(self, added_after: Optional[str] = None) -> list[dict]:
        """Fetches STIX indicators from subscribed collections."""
        if not TAXII_AVAILABLE or not self._collections:
            return []

        all_indicators = []
        for collection in self._collections:
            try:
                kwargs = {}
                if added_after:
                    kwargs['added_after'] = added_after

                bundle = collection.get_objects(**kwargs)
                for obj in bundle.get('objects', []):
                    parsed = self._parse_stix_object(obj)
                    if parsed:
                        all_indicators.append(parsed)
            except Exception as e:
                logger.error(f"TAXII fetch error for collection {collection.id}: {e}")

        logger.info(f"Fetched {len(all_indicators)} indicators from TAXII")
        return all_indicators

    def _parse_stix_object(self, obj: dict) -> Optional[dict]:
        """Extracts actionable fields from a STIX object."""
        obj_type = obj.get('type')

        if obj_type == 'indicator':
            return {
                'type': 'indicator',
                'id': obj.get('id'),
                'pattern': obj.get('pattern', ''),
                'indicator_types': obj.get('indicator_types', []),
                'valid_from': obj.get('valid_from'),
                'confidence': obj.get('confidence', 50),
                'labels': obj.get('labels', []),
            }

        if obj_type == 'ipv4-addr':
            return {
                'type': 'ip_reputation',
                'ip': obj.get('value'),
                'score': 0.9,  # From threat intel — treat as high risk
                'source': 'stix_taxii',
                'labels': obj.get('labels', []),
            }

        if obj_type == 'attack-pattern':
            return {
                'type': 'attack_pattern',
                'id': obj.get('id'),
                'name': obj.get('name'),
                'description': obj.get('description', ''),
                'external_refs': [
                    r.get('external_id') for r in obj.get('external_references', [])
                ],
            }

        return None

    def extract_ip_indicators(self, indicators: list[dict]) -> list[dict]:
        """Filters and normalizes IP reputation indicators."""
        return [
            {
                'ip': ind['ip'],
                'score': ind.get('score', 0.8),
                'source': ind.get('source', 'stix'),
                'tags': ind.get('labels', []),
            }
            for ind in indicators
            if ind.get('type') == 'ip_reputation' and ind.get('ip')
        ]
