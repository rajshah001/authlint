#!/usr/bin/env python3
"""Publish the trained Authlint MLX QLoRA adapter and MODEL_CARD.md to HuggingFace Hub."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from huggingface_hub import HfApi


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Upload an Authlint MLX LoRA adapter directory + MODEL_CARD.md to HuggingFace."
    )
    parser.add_argument(
        "--repo-id",
        default="rajshah001/authlint-qwen25-7b-lora",
        help="Target HuggingFace repository ID (<user>/<repo>).",
    )
    parser.add_argument(
        "--adapter-dir",
        default="adapters/authlint-qwen25-7b-lora",
        help="Local directory containing adapters.safetensors and adapter_config.json.",
    )
    parser.add_argument(
        "--model-card",
        default="MODEL_CARD.md",
        help="Path to model card uploaded as README.md in the HF repo.",
    )
    parser.add_argument("--private", action="store_true", help="Create/keep HF repo private.")
    args = parser.parse_args()

    adapter_dir = Path(args.adapter_dir).resolve()
    card_path = Path(args.model_card).resolve()
    if not (adapter_dir / "adapters.safetensors").exists():
        print(f"error: {adapter_dir / 'adapters.safetensors'} not found.", file=sys.stderr)
        return 1
    if not card_path.exists():
        print(f"error: {card_path} not found.", file=sys.stderr)
        return 1

    api = HfApi()
    try:
        me = api.whoami()
    except Exception as exc:
        print(
            "error: not authenticated with HuggingFace Hub. "
            "Run `hf auth login` (or export HF_TOKEN=...) first.\n"
            f"Detail: {exc}",
            file=sys.stderr,
        )
        return 2

    print(f"Authenticated as: {me.get('name', 'unknown')}")
    api.create_repo(repo_id=args.repo_id, repo_type="model", private=args.private, exist_ok=True)
    api.upload_folder(
        folder_path=str(adapter_dir),
        repo_id=args.repo_id,
        repo_type="model",
        commit_message="Upload Authlint MLX QLoRA adapter",
    )
    api.upload_file(
        path_or_fileobj=str(card_path),
        path_in_repo="README.md",
        repo_id=args.repo_id,
        repo_type="model",
        commit_message="Add Authlint model card",
    )
    print(f"Published: https://huggingface.co/{args.repo_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
