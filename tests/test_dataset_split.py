"""Tests for the MLX dataset export split: valid_ratio bounds and per-class training floor."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from authlint.dataset import export_mlx_dataset


def _write_corpus(path: Path, n_vulnerable: int, n_safe: int) -> Path:
    records = [{"id": f"pos-{i}", "vulnerable": True} for i in range(n_vulnerable)]
    records += [{"id": f"neg-{i}", "vulnerable": False} for i in range(n_safe)]
    path.write_text(json.dumps(records), encoding="utf-8")
    return path


def _slice_ids(jsonl: Path) -> list[str]:
    ids = []
    for line in jsonl.read_text(encoding="utf-8").splitlines():
        messages = json.loads(line)["messages"]
        prompt = next(m["content"] for m in messages if m["role"] == "user")
        header = next(ln for ln in prompt.splitlines() if ln.startswith("Slice ID: "))
        ids.append(header.removeprefix("Slice ID: "))
    return ids


def _classes(ids: list[str]) -> set[str]:
    return {i.split("-")[0] for i in ids}


@pytest.mark.parametrize("ratio", [0, 1, 1.5, -0.5, float("nan")])
def test_valid_ratio_outside_open_unit_interval_writes_nothing(
    tmp_path: Path, ratio: float
) -> None:
    corpus = _write_corpus(tmp_path / "corpus.json", 4, 4)
    out_dir = tmp_path / "out"

    with pytest.raises(ValueError, match="valid_ratio"):
        export_mlx_dataset(corpus, out_dir, valid_ratio=ratio)

    assert not out_dir.exists()


@pytest.mark.parametrize("ratio", [0.875, 0.9])
def test_high_valid_ratio_keeps_one_training_record_per_class(tmp_path: Path, ratio: float) -> None:
    corpus = _write_corpus(tmp_path / "corpus.json", 4, 4)
    out_dir = tmp_path / "out"

    assert export_mlx_dataset(corpus, out_dir, valid_ratio=ratio) == (2, 6)

    train_ids = _slice_ids(out_dir / "train.jsonl")
    valid_ids = _slice_ids(out_dir / "valid.jsonl")
    assert _classes(train_ids) == {"pos", "neg"}
    all_ids = [f"{cls}-{i}" for cls in ("pos", "neg") for i in range(4)]
    assert sorted(train_ids + valid_ids) == sorted(all_ids)


def test_classes_under_four_records_stay_out_of_validation(tmp_path: Path) -> None:
    corpus = _write_corpus(tmp_path / "corpus.json", 4, 3)
    out_dir = tmp_path / "out"

    assert export_mlx_dataset(corpus, out_dir, valid_ratio=0.9) == (4, 3)
    assert _classes(_slice_ids(out_dir / "valid.jsonl")) == {"pos"}


def test_default_ratio_split_matches_pre_guard_output(tmp_path: Path) -> None:
    corpus = _write_corpus(tmp_path / "corpus.json", 4, 4)
    out_dir = tmp_path / "out"

    assert export_mlx_dataset(corpus, out_dir) == (6, 2)
    # Recorded from the implementation before the valid_ratio guard (seed=42).
    train_ids = ["neg-2", "pos-3", "pos-0", "neg-0", "pos-1", "neg-1"]
    assert _slice_ids(out_dir / "train.jsonl") == train_ids
    assert _slice_ids(out_dir / "valid.jsonl") == ["neg-3", "pos-2"]
