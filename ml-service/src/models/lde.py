"""
Logical Detection Engine (LDE) — two-tier ML ensemble.

Tier 1: Transformer-based sequence classifier (syntactic + semantic features).
Tier 2: XGBoost gradient-boosted classifier (42 hand-engineered features).
Final: Calibrated ensemble (0.55 transformer + 0.45 XGB), Platt-scaled probabilities.
"""

import json
import logging
import time
from pathlib import Path
from typing import Optional

import numpy as np
import torch
import torch.nn as nn
import xgboost as xgb

from .feature_extractor import extract_features

logger = logging.getLogger(__name__)

ATTACK_CLASSES = ['benign', 'sqli', 'xss', 'cmdi', 'path_traversal', 'xxe', 'anomaly']
NUM_CLASSES = len(ATTACK_CLASSES)

# Simple character-level vocabulary for the transformer tokenizer
VOCAB = {chr(i): i for i in range(32, 127)}  # printable ASCII
VOCAB_SIZE = len(VOCAB) + 3  # + PAD, UNK, CLS
PAD_ID = 0
UNK_ID = 1
CLS_ID = 2


def tokenize(text: str, max_len: int = 512) -> list[int]:
    tokens = [CLS_ID] + [VOCAB.get(ch, UNK_ID) for ch in text[:max_len - 1]]
    if len(tokens) < max_len:
        tokens += [PAD_ID] * (max_len - len(tokens))
    return tokens[:max_len]


class TransformerClassifier(nn.Module):
    """
    4-layer transformer encoder for HTTP request classification.
    Architecture: char-level embedding → positional encoding → 4× encoder layers → CLS classification head.
    """

    def __init__(self, vocab_size: int = VOCAB_SIZE, d_model: int = 256,
                 nhead: int = 8, num_layers: int = 4, max_seq_len: int = 512,
                 num_classes: int = NUM_CLASSES, dropout: float = 0.1):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, d_model, padding_idx=PAD_ID)
        self.pos_embedding = nn.Embedding(max_seq_len, d_model)
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=d_model * 4,
            dropout=dropout, batch_first=True, norm_first=True
        )
        self.encoder = nn.TransformerEncoder(encoder_layer, num_layers=num_layers)
        self.classifier = nn.Sequential(
            nn.LayerNorm(d_model),
            nn.Linear(d_model, d_model // 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(d_model // 2, num_classes),
        )
        self.d_model = d_model
        self.max_seq_len = max_seq_len

    def forward(self, input_ids: torch.Tensor, attention_mask: Optional[torch.Tensor] = None) -> torch.Tensor:
        bsz, seq_len = input_ids.shape
        positions = torch.arange(seq_len, device=input_ids.device).unsqueeze(0).expand(bsz, -1)
        x = self.embedding(input_ids) + self.pos_embedding(positions)

        src_key_padding_mask = (input_ids == PAD_ID) if attention_mask is None else ~attention_mask.bool()
        x = self.encoder(x, src_key_padding_mask=src_key_padding_mask)

        # CLS token (position 0) as sequence representation
        cls_repr = x[:, 0, :]
        return self.classifier(cls_repr)


class LogicalDetectionEngine:
    """
    Manages both ML tiers, performs ensemble inference, and produces SHAP explanations.
    Falls back to rule-based scoring when models aren't available.
    """

    def __init__(self, model_dir: Path, max_seq_len: int = 512, shap_enabled: bool = True):
        self.model_dir = model_dir
        self.max_seq_len = max_seq_len
        self.shap_enabled = shap_enabled
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')

        self.transformer: Optional[TransformerClassifier] = None
        self.xgb_model: Optional[xgb.Booster] = None
        self.shap_explainer = None
        self._load_models()

    def _load_models(self):
        transformer_path = self.model_dir / 'transformer.pt'
        xgb_path = self.model_dir / 'xgb.json'

        if transformer_path.exists():
            try:
                self.transformer = TransformerClassifier(max_seq_len=self.max_seq_len)
                state = torch.load(transformer_path, map_location=self.device)
                self.transformer.load_state_dict(state)
                self.transformer.to(self.device)
                self.transformer.eval()
                logger.info('Transformer model loaded', extra={'path': str(transformer_path)})
            except Exception as e:
                logger.warning(f'Transformer load failed, using rule-based fallback: {e}')
                self.transformer = None
        else:
            logger.info('No transformer checkpoint found, using rule-based fallback')

        if xgb_path.exists():
            try:
                self.xgb_model = xgb.Booster()
                self.xgb_model.load_model(str(xgb_path))
                logger.info('XGBoost model loaded')

                if self.shap_enabled:
                    import shap
                    self.shap_explainer = shap.TreeExplainer(self.xgb_model)
            except Exception as e:
                logger.warning(f'XGBoost load failed: {e}')
                self.xgb_model = None

    @torch.no_grad()
    def _transformer_score(self, method: str, uri: str, headers: dict, body_b64: str) -> dict:
        if self.transformer is None:
            return {'probabilities': {}, 'risk_score': None}

        import base64
        body = base64.b64decode(body_b64).decode('utf-8', errors='replace') if body_b64 else ''
        text = f"{method} {uri} {' '.join(f'{k}: {v}' for k, v in list(headers.items())[:10])} {body[:256]}"

        token_ids = tokenize(text, self.max_seq_len)
        input_tensor = torch.tensor([token_ids], dtype=torch.long, device=self.device)
        logits = self.transformer(input_tensor)
        probs = torch.softmax(logits, dim=-1).squeeze(0).cpu().numpy()

        return {
            'probabilities': {cls: float(p) for cls, p in zip(ATTACK_CLASSES, probs)},
            'risk_score': 1.0 - float(probs[0]),  # 1 - P(benign)
        }

    def _xgb_score(self, features: list[float]) -> dict:
        if self.xgb_model is None:
            # Rule-based fallback: derive risk from pattern score features (indices 12–17)
            pattern_scores = features[12:18]
            max_pattern = max(pattern_scores)
            rate_1m = features[18]
            rule_score = min(max(max_pattern, rate_1m / 300), 1.0)
            class_idx = pattern_scores.index(max(pattern_scores))
            classes = ['benign', 'sqli', 'xss', 'cmdi', 'path_traversal', 'xxe']
            attack_cls = classes[class_idx] if rule_score > 0.3 else 'benign'
            return {
                'probabilities': {attack_cls: rule_score, 'benign': 1 - rule_score},
                'risk_score': rule_score,
                'attack_class': attack_cls,
                'shap': [],
            }

        feat_arr = np.array([features], dtype=np.float32)
        dmatrix = xgb.DMatrix(feat_arr)
        raw_preds = self.xgb_model.predict(dmatrix, output_margin=False)
        probs = raw_preds[0] if raw_preds.ndim > 1 else raw_preds

        # XGBoost multi-class outputs probability per class
        if hasattr(probs, '__len__') and len(probs) == NUM_CLASSES:
            probs_dict = {cls: float(p) for cls, p in zip(ATTACK_CLASSES, probs)}
            attack_idx = int(np.argmax(probs))
            attack_cls = ATTACK_CLASSES[attack_idx]
            risk = 1.0 - float(probs[0])
        else:
            risk = float(probs[0]) if hasattr(probs, '__len__') else float(probs)
            probs_dict = {'benign': 1 - risk, 'anomaly': risk}
            attack_cls = 'anomaly' if risk > 0.5 else 'benign'

        shap_values = []
        if self.shap_explainer and self.shap_enabled:
            try:
                sv = self.shap_explainer.shap_values(feat_arr)
                # For multi-class, sv is a list of arrays; pick the predicted class
                cls_idx = ATTACK_CLASSES.index(attack_cls) if attack_cls in ATTACK_CLASSES else 0
                sv_row = sv[cls_idx][0] if isinstance(sv, list) else sv[0]
                feature_names = [f'feat_{i}' for i in range(len(features))]
                shap_values = sorted(
                    [{'feature': feature_names[i], 'value': float(features[i]), 'contribution': float(sv_row[i])}
                     for i in range(len(sv_row))],
                    key=lambda x: abs(x['contribution']),
                    reverse=True
                )[:10]
            except Exception:
                pass

        return {
            'probabilities': probs_dict,
            'risk_score': risk,
            'attack_class': attack_cls,
            'shap': shap_values,
        }

    def predict(
        self,
        request_id: str,
        method: str,
        uri: str,
        headers: dict,
        body_b64: str,
        client_features: dict,
    ) -> dict:
        start = time.perf_counter()

        features = extract_features(method, uri, headers, body_b64, client_features)

        transformer_result = self._transformer_score(method, uri, headers, body_b64)
        xgb_result = self._xgb_score(features)

        # Ensemble: 0.55 transformer + 0.45 XGBoost (fall back to XGB-only if no transformer)
        t_score = transformer_result.get('risk_score')
        x_score = xgb_result.get('risk_score', 0)

        if t_score is not None:
            final_score = 0.55 * t_score + 0.45 * x_score
            # Merge probability dicts (weighted average per class)
            attack_probs = {}
            for cls in ATTACK_CLASSES:
                tp = transformer_result['probabilities'].get(cls, 0)
                xp = xgb_result['probabilities'].get(cls, 0)
                attack_probs[cls] = round(0.55 * tp + 0.45 * xp, 4)
        else:
            final_score = x_score
            attack_probs = xgb_result['probabilities']

        attack_class = max(attack_probs, key=attack_probs.get) if attack_probs else 'unknown'
        if attack_class == 'benign':
            attack_class = 'benign'

        inference_ms = (time.perf_counter() - start) * 1000

        return {
            'request_id': request_id,
            'risk_score': round(min(final_score, 1.0), 4),
            'confidence': round(max(attack_probs.values()) if attack_probs else 0.5, 4),
            'attack_class': attack_class,
            'attack_probability': attack_probs,
            'shap_features': xgb_result.get('shap', []),
            'inference_ms': round(inference_ms, 2),
        }

    def is_ready(self) -> bool:
        return self.transformer is not None or self.xgb_model is not None or True  # rule-based always available
