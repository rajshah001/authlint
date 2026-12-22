---
license: mit
base_model: mlx-community/Qwen2.5-Coder-7B-Instruct-4bit
library_name: mlx-lm
tags:
  - security
  - appsec
  - devsecops
  - authorization
  - bola
  - idor
  - cwe-639
  - cwe-862
  - cwe-863
  - cwe-915
  - cwe-840
  - slm
  - mlx
  - lora
---

# Authlint — Qwen2.5-Coder-7B MLX QLoRA Adapter (`v0.2.0`)

A lightweight **4-bit LoRA adapter (`5.767M` trainable params = `0.076%` of `7.62B`)** trained on **Apple M4 (16 GB unified memory)** to detect authorization and business-logic vulnerabilities (`AUTHZ-001..006`) over compact Tree-sitter `AuthzSlice` contexts.

Designed for **self-hosted, zero-egress** code review inside [rajshah001/authlint](https://github.com/rajshah001/authlint).

## Training Configuration
- **Base model:** `mlx-community/Qwen2.5-Coder-7B-Instruct-4bit`
- **Method:** MLX QLoRA (`--fine-tune-type lora`, `num_layers=8`, `rank=8`, `--mask-prompt`, `--grad-checkpoint`)
- **Optimizer:** Adam, `lr=2e-5`, `batch_size=1`, `iters=97` (`1.0` epoch), `max_seq_length=1408`
- **Format:** Chain-of-Thought-first JSON (`"reasoning"` emitted *before* `"vulnerable"` to prevent verdict-shortcut collapse discovered in v0.1)
- **Dataset:** `data/training_corpus.json` (`115` balanced cases: `97` train / `18` valid; `58 vuln / 57 safe`; includes `8` real reviewed GHSA fix pairs mined via `authlint mine-ghsa` + multi-framework hard negatives; strictly zero overlap with `data/authz_bench.json`)
- **Validation Loss Curve:** `iter 1: 1.494` → `iter 32: 0.738` → `iter 64: 0.682` → `iter 96: 0.631` → **`iter 97: 0.630`** (`train_loss 0.767`, zero overfitting; down from 3B v2 best `0.853`)

## Held-Out Benchmark (`data/authz_bench.json`, 40 disjoint cases)

| Mode | Model | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rules` | Deterministic rules | 15 | 4 | 16 | 5 | 78.9% | 75.0% | 76.9% | 20.0% |
| `slm` | Base 3B (zero-shot) | 20 | 20 | 0 | 0 | 50.0% | 100.0% | 66.7% | 100.0% |
| `slm` | 3B LoRA v2 | 12 | 6 | 14 | 8 | 66.7% | 60.0% | 63.2% | 30.0% |
| **`slm`** | **7B LoRA v0.2** | 10 | **2** | **18** | 10 | **83.3%** | 50.0% | 62.5% | **10.0%** |
| `hybrid` | Rules + 3B LoRA v2 | 19 | 7 | 13 | 1 | 73.1% | 95.0% | 82.6% | 35.0% |
| **`hybrid`** | **Rules + 7B LoRA v0.2** | 18 | **6** | **14** | 2 | **75.0%** | **90.0%** | **81.8%** | **30.0%** |

## Real-World E2E Validation
- **`erev0s/VAmPI@9d79f9d`** (`14` slices): **`7` real findings (`3 CRITICAL`, `4 HIGH`)**, including `GET /createdb` (unauthenticated DB reset) missed by the deterministic rules exemption.
- **`fastapi/full-stack-fastapi-template@7578e89`** (`23` slices): **`2` findings** (`1` real unauthenticated `POST /private/users/` + `1` FP on `POST /login/test-token`) — down from **7 false positives** with 3B (**`85.7%` FP reduction**!).

## Usage
```bash
authlint scan ./my-api \
  --mode hybrid \
  --backend mlx \
  --model mlx-community/Qwen2.5-Coder-7B-Instruct-4bit \
  --adapter ./authlint-qwen25-7b-lora
```

## Limitations
- Seed corpus (`115` cases) is still small relative to production multi-thousand-commit security corpora; occasional mislabeled reasoning occurs (e.g., describing missing auth on a raw SQL route as SQLi).
- Pair with deterministic `--mode rules` in CI gates (`--fail-on high`) and use `--mode hybrid` for deeper security review.
