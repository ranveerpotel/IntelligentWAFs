"""
Bot Detection Model — LSTM-based behavioral sequence classifier.

Input: session request sequence (up to 20 requests), each with timing + endpoint + size features.
Output: bot probability ∈ [0, 1].

Combines with passive TLS fingerprint score from the proxy layer.
"""

import logging
import time
from pathlib import Path
from typing import Optional

import numpy as np
import torch
import torch.nn as nn

logger = logging.getLogger(__name__)

# Per-request feature vector for the LSTM
# [delta_t, method_encoded, path_depth, body_len_norm, ua_len_norm, is_api_endpoint]
SEQ_FEATURE_DIM = 6
MAX_SEQ_LEN = 20
HIDDEN_DIM = 64
NUM_LAYERS = 2


def encode_method(method: str) -> float:
    mapping = {'GET': 0.0, 'POST': 0.2, 'PUT': 0.4, 'PATCH': 0.6, 'DELETE': 0.8, 'OPTIONS': 1.0}
    return mapping.get(method.upper(), 0.5)


def featurize_request(req: dict, prev_ts: Optional[float]) -> list[float]:
    ts = req.get('ts', 0)
    delta_t = (ts - prev_ts) / 1000.0 if prev_ts else 0.0  # seconds
    method = req.get('method', 'GET')
    path = req.get('path', '/')
    ua_len = req.get('ua_len', 0)
    body_len = req.get('body_len', 0)
    path_depth = len([p for p in path.split('/') if p])
    is_api = 1.0 if path.startswith('/api') else 0.0

    return [
        min(delta_t / 60.0, 1.0),          # normalized delta time (cap at 60s)
        encode_method(method),
        min(path_depth / 10.0, 1.0),
        min(int(body_len) / 10000.0, 1.0),
        min(ua_len / 500.0, 1.0),
        is_api,
    ]


def build_sequence_tensor(request_sequence: list[dict]) -> torch.Tensor:
    """Converts a list of request dicts to a (1, seq_len, features) tensor."""
    if not request_sequence:
        return torch.zeros(1, 1, SEQ_FEATURE_DIM)

    features = []
    prev_ts = None
    for req in request_sequence[-MAX_SEQ_LEN:]:
        features.append(featurize_request(req, prev_ts))
        prev_ts = req.get('ts', prev_ts)

    tensor = torch.tensor([features], dtype=torch.float32)
    return tensor


class BotDetectorLSTM(nn.Module):
    """
    Bidirectional LSTM for bot detection from request behavioral sequences.
    """

    def __init__(self, input_dim: int = SEQ_FEATURE_DIM, hidden_dim: int = HIDDEN_DIM,
                 num_layers: int = NUM_LAYERS, dropout: float = 0.2):
        super().__init__()
        self.lstm = nn.LSTM(
            input_dim, hidden_dim, num_layers=num_layers,
            batch_first=True, bidirectional=True, dropout=dropout if num_layers > 1 else 0
        )
        self.attention = nn.Linear(hidden_dim * 2, 1)
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim * 2, 32),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(32, 1),
            nn.Sigmoid(),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        lstm_out, _ = self.lstm(x)  # (batch, seq, hidden*2)
        attn_weights = torch.softmax(self.attention(lstm_out), dim=1)  # (batch, seq, 1)
        context = (lstm_out * attn_weights).sum(dim=1)  # (batch, hidden*2)
        return self.classifier(context).squeeze(-1)


class BotDetector:
    def __init__(self, model_dir: Path):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model: Optional[BotDetectorLSTM] = None
        self._load(model_dir)

    def _load(self, model_dir: Path):
        checkpoint = model_dir / 'bot_detector.pt'
        if checkpoint.exists():
            try:
                self.model = BotDetectorLSTM()
                state = torch.load(checkpoint, map_location=self.device)
                self.model.load_state_dict(state)
                self.model.to(self.device)
                self.model.eval()
                logger.info('Bot detector LSTM loaded')
            except Exception as e:
                logger.warning(f'Bot detector load failed, using heuristics: {e}')
                self.model = None
        else:
            logger.info('No bot detector checkpoint found, using heuristics')

    @torch.no_grad()
    def score(self, session_id: str, request_sequence: list[dict], fingerprint_hash: str) -> dict:
        start = time.perf_counter()

        if not request_sequence:
            return {'bot_probability': 0.3, 'inference_ms': 0, 'method': 'heuristic'}

        if self.model is not None:
            seq_tensor = build_sequence_tensor(request_sequence).to(self.device)
            prob = float(self.model(seq_tensor).item())
            method = 'lstm'
        else:
            # Heuristic fallback: detect bot-like timing patterns
            prob = self._heuristic_score(request_sequence)
            method = 'heuristic'

        inference_ms = (time.perf_counter() - start) * 1000
        return {
            'bot_probability': round(min(prob, 1.0), 4),
            'session_id': session_id,
            'inference_ms': round(inference_ms, 2),
            'method': method,
        }

    def _heuristic_score(self, sequence: list[dict]) -> float:
        """
        Heuristic bot score based on request timing uniformity and endpoint patterns.
        Human users exhibit high variance in inter-request timing; bots are uniform.
        """
        if len(sequence) < 3:
            return 0.2

        timestamps = [r.get('ts', 0) for r in sequence if r.get('ts')]
        if len(timestamps) < 3:
            return 0.2

        deltas = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
        mean_delta = np.mean(deltas)
        std_delta = np.std(deltas)

        # Low variance → bot-like (coefficient of variation < 0.1)
        cv = std_delta / mean_delta if mean_delta > 0 else 1
        timing_score = max(0.0, 1.0 - cv * 2)  # CV of 0 → score 1.0, CV of 0.5+ → score 0

        # Check for systematic endpoint enumeration
        paths = [r.get('path', '/') for r in sequence]
        unique_path_prefixes = len(set(p.split('/')[1] if len(p.split('/')) > 1 else p for p in paths))
        path_diversity_score = 1.0 - min(unique_path_prefixes / len(paths), 1.0)

        return float(np.clip(0.6 * timing_score + 0.4 * path_diversity_score, 0, 1))
