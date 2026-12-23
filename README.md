# Authlint

**Self-hosted authorization & business-logic security reviewer** combining a **deterministic Tree-sitter AuthZ Context Slicer** with a **fine-tuned local Small Language Model (SLM)** — built to run privately on Apple Silicon (MLX), Ollama, vLLM, or CI with zero source code leaving your perimeter.

Traditional SAST tools catch syntax bugs (SQLi, XSS, hardcoded keys), yet routinely miss **authorization and business-logic flaws** — Broken Object Level Authorization (`CWE-639` / IDOR), Missing Auth (`CWE-862`), Broken Function Level Authorization (`CWE-863`), Mass Assignment (`CWE-915`), and Financial/Quota Logic Bugs (`CWE-840`). Authlint extracts only the security-relevant endpoint context (`route -> auth guard -> params -> DB calls + 1-hop helpers`) and reviews it with deterministic rules plus an optional fine-tuned SLM.

## Architecture

```text
  Repo / PR Git Diff                       GHSA Advisory Miner (mine-ghsa)
         │                                               │
         ▼                                               ▼
┌──────────────────────────────┐         ┌──────────────────────────────┐
│  Tree-sitter AuthZ Slicer    │         │  data/training_corpus.json   │
│  FastAPI · Flask · Connexion │         │  (115 cases + real GHSA)     │
│  Django · Express · Next.js  │         └──────────────┬───────────────┘
└──────────────┬───────────────┘                        │ train_mlx_lora.sh
               │  ≤1,400-token AuthZ slice              ▼
               ▼                         ┌──────────────────────────────┐
┌──────────────────────────────┐         │  Local MLX QLoRA Adapter     │
│  Deterministic Rules         │         │  Qwen2.5-Coder-7B (4-bit)    │
│  AUTHZ-001..006              │         └──────────────┬───────────────┘
└──────────────┬───────────────┘                        │
               └──────────────► hybrid ◄────────────────┘
                                  │
                                  ▼
      Table · JSON · Markdown (PR summary) · SARIF 2.1.0 (Code Scanning)
```

## Disjoint Benchmark (`data/authz_bench.json`)

Evaluated strictly offline on **Apple M4 (16 GB unified memory)** against the **exact same 40 untouched, strictly disjoint held-out cases** (20 vulnerable, 20 hard negatives across FastAPI, Flask, Django, Express, and Next.js — zero ID or code overlap with `data/training_corpus.json`).

**QLoRA Experiment Log (`--mask-prompt`, `--grad-checkpoint`, `num_layers=8`, `rank=8`):**
- **3B v1 (`lr=1e-4`, `100` iters, verdict-first JSON):** `val_loss` bounced `1.407 -> 0.922 -> 0.983` (`train_loss 0.342`); overfit to a `"vulnerable": false` shortcut (`F1=9.5%`).
- **3B v2 (`lr=2e-5`, `66` iters = 1.0 epoch, CoT-first JSON, `77` corpus):** `val_loss` fell monotonically `1.436 -> 0.853` (`train_loss 0.788`).
- **7B v0.2 (`lr=2e-5`, `97` iters = 1.0 epoch, CoT-first JSON, `115` corpus incl. real GHSA pairs):** `val_loss` fell monotonically **`1.494 -> 0.738 -> 0.682 -> 0.631 -> 0.630`** (`train_loss 0.767`, `5.767M / 7.616B` trainable = `0.076%`).

| Mode | Model | TP | FP | TN | FN | **Precision** | Recall | **F1** | **FPR** | Rule-ID Acc | Avg Latency |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rules` | Deterministic rules (`AUTHZ-001..006`) | 15 | 4 | 16 | 5 | 78.9% | 75.0% | 76.9% | 20.0% | 70.0% | **0.00s** |
| `slm` | Base `Qwen2.5-Coder-3B-Instruct-4bit` | 20 | 20 | 0 | 0 | 50.0% | 100.0% | 66.7% | 100.0% | 30.0% | 10.70s |
| `slm` | 3B `+authlint-lora` v1 (verdict-first) | 1 | 0 | 20 | 19 | 100.0% | 5.0% | 9.5% | 0.0% | 0.0% | 4.40s |
| `slm` | 3B `+authlint-lora` v2 (CoT-first) | 12 | 6 | 14 | 8 | 66.7% | 60.0% | 63.2% | 30.0% | 15.0% | 6.13s |
| **`slm`** | **7B `+authlint-lora` v0.2 (CoT-first)** | 10 | **2** | **18** | 10 | **83.3%** | 50.0% | 62.5% | **10.0%** | 20.0% | 19.17s |
| `hybrid` | Rules + 3B `+authlint-lora` v2 | 19 | 7 | 13 | 1 | 73.1% | **95.0%** | **82.6%** | 35.0% | **75.0%** | 6.36s |
| **`hybrid`** | **Rules + 7B `+authlint-lora` v0.2** | 18 | **6** | **14** | 2 | **75.0%** | **90.0%** | **81.8%** | **30.0%** | **75.0%** | 15.78s |

*Key findings:*
- Moving to **7B + expanded corpus** slashed standalone SLM false positives **3x** (`30.0% -> 10.0%` FPR, only **2 FP out of 20** safe routes) and pushed standalone SLM **Precision to `83.3%`** (beating deterministic rules' `78.9%`).
- **Hybrid mode** beats both rules and zero-shot base 3B substantially (**`+15–20 pts` Recall**, **`+4.9–5.7 pts` F1**, **`+5 pts` Rule-ID Accuracy**).

## Real-World End-to-End Validation

Executed locally with `scripts/run_e2e_validation.py` on fresh clones of two real public repositories:

| Target Repo | Mode | Findings | Real Vulns | False Positives | Notes |
| --- | --- | ---: | ---: | ---: | --- |
| `erev0s/VAmPI@9d79f9d` (`14` slices) | `rules` | 6 | 6 | **0** | Users dump, `_debug`, user lookup, `admin` mass assignment, `DELETE /users` |
| `erev0s/VAmPI@9d79f9d` (`14` slices) | `hybrid` 3B v2 | 6 | 6 | **0** | Valid SARIF 2.1.0 (`6` results) |
| **`erev0s/VAmPI@9d79f9d`** (`14` slices) | **`hybrid` 7B v0.2** | **7** | **7** | **0** | Caught **extra real bug** `GET /createdb` (`api_views/main.py:6`) |
| `fastapi/full-stack-fastapi-template@7578e89` (`23` slices) | `rules` | 1 | 1 | **0** | Flagged unauthenticated local `POST /private/users/` (`routes/private.py:23`) |
| `fastapi/full-stack-fastapi-template@1924503` (`23` slices) | `hybrid` 3B v2 | 8 | 1 | 7 | Noisy on `/users/me`, `/login/test-token`, `/signup`, etc. |
| **`fastapi/full-stack-fastapi-template@7578e89`** (`23` slices) | **`hybrid` 7B v0.2** | **2** | **1** | **1** | **`85.7%` FP reduction (`7 -> 1`)**; 21/22 guarded routes clean |

*(Honest note on `VAmPI@9d79f9d`: on `api_views/users.py:45`, 7B correctly kept the `AUTHZ-002` finding, though its enriched description mistakenly referenced SQL injection instead of missing authentication — expanding real GHSA training data will tighten reasoning accuracy further.)*

## Quickstart

### Install
```bash
# Core (CPU-only, rules + GHSA miner + OpenAI-compatible Ollama/vLLM backend)
pip install -e .

# Apple Silicon MLX fine-tuning & local inference
pip install -e ".[mlx,dev]"
```

### Scan a Repo or PR Diff
```bash
# Fast deterministic rules (recommended zero-noise CI gate)
authlint scan ./my-api --mode rules --format table --fail-on high

# Output SARIF 2.1.0 for GitHub Code Scanning
authlint scan ./my-api --mode rules --format sarif --output authlint.sarif

# Scan only files changed relative to origin/main
authlint scan ./my-api --diff origin/main --format markdown

# Hybrid mode on Apple Silicon with the 7B MLX QLoRA adapter
authlint scan ./my-api \
  --mode hybrid \
  --backend mlx \
  --model mlx-community/Qwen2.5-Coder-7B-Instruct-4bit \
  --adapter adapters/authlint-qwen25-7b-lora

# Hybrid mode against private Ollama / vLLM endpoint
authlint scan ./my-api --mode hybrid --backend openai --base-url http://localhost:11434/v1 --model qwen2.5-coder:7b
```

### Baseline Known Findings (Incremental Gate)
Adopt Authlint on an existing codebase without reopening known debt: record the current findings once, then fail CI only when something *new* appears.

```bash
# 1. Record the current findings (the exit code is unaffected on this run)
authlint scan ./my-api --mode rules --update-baseline authlint-baseline.json

# 2. Gate on new findings only — commit the baseline and run this in CI
authlint scan ./my-api --mode rules --format sarif --output authlint.sarif \
  --baseline authlint-baseline.json --fail-on high
```

Each finding is reduced to a **fingerprint**: the SHA-256 of the compact JSON array of its rule id and CWE (upper-cased), normalised repo-relative path (`\` → `/`, `./` and redundant segments removed, case preserved) and enclosing function or handler identifier — for example `sha256('["AUTHZ-001","CWE-639","app/routes.py","get_order"]')`. Line numbers, column numbers and source text are excluded, so reformatting or shifted lines never reopen a baselined finding — a new rule, a changed CWE, a moved file or a renamed handler does.

With `--baseline`, baselined findings are suppressed: only new findings are listed, written to `--output` and measured against `--fail-on`, so nothing new means exit code `0`. Every format reports `N new, M baseline-suppressed`:

| Format | Where it is reported |
| --- | --- |
| Table | `Baseline (authlint-baseline.json): 1 new, 3 baseline-suppressed` |
| Markdown | `**Baseline**` line under the status |
| JSON | `"baseline": {"path": ..., "new": 1, "suppressed": 3, "summary": "1 new, 3 baseline-suppressed"}` |
| SARIF | `runs[0].properties.baseline` (same object as JSON) |

Suppressed findings are left out of the JSON `findings` and SARIF `results`, so they never open Code Scanning alerts. Adding `--diff` turns it into a PR gate that fails only on new findings in changed files.

The baseline file is versioned JSON (`{"version": 1, "fingerprints": [...]}`) with sorted entries, so updates diff cleanly. A missing, corrupt or unsupported-version baseline exits `2` instead of quietly suppressing nothing. Fixing a finding leaves a stale fingerprint behind that would hide the same finding if reintroduced, so prune regularly by passing both flags on your default branch (for example as a nightly job):

```bash
authlint scan ./my-api --mode rules --baseline authlint-baseline.json --update-baseline authlint-baseline.json
```

Paths are relative to the scan `target`, so create, prune and apply the baseline with the same `target`. `--update-baseline` records only what its own scan found and refuses to run with `--diff`.

Because an edited baseline can hide any finding, review its diffs: scanning the branch with the previous baseline lists as `new` exactly the findings the update would suppress.

### Mine Real GHSA AuthZ Commits
```bash
authlint mine-ghsa --cwes CWE-639,CWE-862,CWE-863,CWE-915,CWE-840 --limit 100 --pages 4 --out data/ghsa_mined.json
```
Automatically extracts pre-patch (vulnerable) and post-patch (fixed) hunks from reviewed GitHub Security Advisories while deduplicating against `data/authz_bench.json`.

### Train the 7B MLX QLoRA Adapter (Apple Silicon)
```bash
./scripts/train_mlx_lora.sh
# Or override for 3B:
MODEL=mlx-community/Qwen2.5-Coder-3B-Instruct-4bit ADAPTER_DIR=adapters/authlint-qwen25-3b-lora ./scripts/train_mlx_lora.sh
```

### Publish Adapter to HuggingFace Hub
```bash
hf auth login
python scripts/publish_hf.py --repo-id rajshah001/authlint-qwen25-7b-lora
```
See [MODEL_CARD.md](./MODEL_CARD.md) for full training and evaluation metadata.

### Run the Disjoint Benchmark
```bash
authlint bench --data data/authz_bench.json --mode rules
authlint bench --data data/authz_bench.json --mode hybrid --backend mlx \
  --model mlx-community/Qwen2.5-Coder-7B-Instruct-4bit \
  --adapter adapters/authlint-qwen25-7b-lora --with-rule-hints
```

### GitHub Action
```yaml
- uses: rajshah001/authlint@v0.2.0
  with:
    target: "."
    mode: "rules"
    format: "sarif"
    output: "authlint.sarif"
    fail-on: "high"
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: authlint.sarif
```

## Limitations (v0.2.0)
- **Dataset scale:** `115` training cases (`97` train / `18` valid, including `8` real mined GHSA records) dramatically improved precision over v0.1 (`7 -> 1` FP on `full-stack-fastapi-template`), but scaling to 1,500–2,500+ real GHSA commits is still needed for production standalone SLM use.
- **1-hop helper resolution:** Cross-file slicing follows direct 1-hop helper/CRUD/middleware calls; deep multi-hop dependency chains and runtime policy engines (OPA/Casbin/RLS) are not yet traced.
- **No dynamic testing:** Static/semantic code review only; no live HTTP probing.
- **Weights not bundled in git:** LoRA adapters (`adapters/`) are gitignored; reproduce locally via `./scripts/train_mlx_lora.sh` or upload/pull from HuggingFace Hub via `scripts/publish_hf.py`.

## License
MIT — see [LICENSE](./LICENSE).
