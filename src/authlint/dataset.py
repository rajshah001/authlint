"""Export curated authorization training corpus into MLX chat JSONL format."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from authlint.backends.base import SYSTEM_PROMPT, build_authz_prompt
from authlint.models import AuthzSlice


def _record_to_slice(item: dict[str, Any]) -> AuthzSlice:
    return AuthzSlice(
        slice_id=str(item["id"]),
        file_path=str(item.get("file_path", "app/routes.py")),
        line_start=int(item.get("line_start", 1)),
        line_end=int(item.get("line_end", 30)),
        language=str(item.get("language", "python")),
        framework=str(item.get("framework", "fastapi")),
        http_method=str(item.get("http_method", "GET")),
        route_path=str(item.get("route_path", "/")),
        handler_name=str(item.get("handler_name", "handler")),
        auth_signals=list(item.get("auth_signals", [])),
        object_id_params=list(item.get("object_id_params", [])),
        db_calls=list(item.get("db_calls", [])),
        code_snippet=str(item.get("code_snippet", "")),
        helper_snippets=list(item.get("helper_snippets", [])),
    )


def export_mlx_dataset(
    corpus_path: str | Path,
    out_dir: str | Path,
    valid_ratio: float = 0.15,
    seed: int = 42,
) -> tuple[int, int]:
    """Write train.jsonl and valid.jsonl in MLX messages chat format.

    Raises ValueError unless 0 < valid_ratio < 1. Every class keeps at least one record in
    train.jsonl.
    """
    if not 0 < valid_ratio < 1:
        raise ValueError(f"valid_ratio must satisfy 0 < valid_ratio < 1, got {valid_ratio}")
    src = Path(corpus_path)
    records = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(records, list) or not records:
        raise ValueError(f"Training corpus must be a non-empty JSON array: {src}")

    rng = random.Random(seed)
    positives = [r for r in records if r.get("vulnerable")]
    negatives = [r for r in records if not r.get("vulnerable")]
    rng.shuffle(positives)
    rng.shuffle(negatives)

    def _split(group: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        n_val = (
            min(max(1, int(round(len(group) * valid_ratio))), len(group) - 1)
            if len(group) >= 4
            else 0
        )
        return group[n_val:], group[:n_val]

    pos_tr, pos_va = _split(positives)
    neg_tr, neg_va = _split(negatives)
    train_items = pos_tr + neg_tr
    valid_items = pos_va + neg_va
    rng.shuffle(train_items)
    rng.shuffle(valid_items)

    def _to_chat_jsonl(items: list[dict[str, Any]]) -> list[str]:
        lines: list[str] = []
        for item in items:
            sl = _record_to_slice(item)
            assistant_obj = {
                "reasoning": str(item.get("reasoning", "")),
                "vulnerable": bool(item.get("vulnerable", False)),
                "dismiss_rules": list(item.get("dismiss_rules", [])),
                "findings": list(item.get("findings", [])),
            }
            row = {
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": build_authz_prompt(sl, rule_hints=None)},
                    {"role": "assistant", "content": json.dumps(assistant_obj)},
                ]
            }
            lines.append(json.dumps(row))
        return lines

    dst = Path(out_dir)
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "train.jsonl").write_text(
        "\n".join(_to_chat_jsonl(train_items)) + "\n", encoding="utf-8"
    )
    (dst / "valid.jsonl").write_text(
        "\n".join(_to_chat_jsonl(valid_items)) + "\n", encoding="utf-8"
    )
    return len(train_items), len(valid_items)
