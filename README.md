# Authlint

**Self-hosted authorization & business-logic security reviewer** combining a **deterministic Tree-sitter AuthZ Context Slicer** with a **fine-tuned local Small Language Model (SLM)** — built to run privately on Apple Silicon (MLX), Ollama, vLLM, or CI with zero source code leaving your perimeter.

Traditional SAST tools catch syntax bugs (SQLi, XSS, hardcoded keys), yet routinely miss **authorization and business-logic flaws** — Broken Object Level Authorization (`CWE-639` / IDOR), Missing Auth (`CWE-862`), Broken Function Level Authorization (`CWE-863`), Mass Assignment (`CWE-915`), and Financial/Quota Logic Bugs (`CWE-840`). Authlint extracts only the security-relevant endpoint context (`route -> auth guard -> params -> DB calls + 1-hop helpers`) and reviews it with deterministic rules plus an optional fine-tuned SLM.

## Architecture

```text
  Repo / PR Git Diff
         │
         ▼
┌──────────────────────────────┐
│  Tree-sitter AuthZ Slicer    │  FastAPI · Flask · Connexion/OpenAPI
│  (slicer.py)                 │  Django/DRF · Express · Next.js App Router
└──────────────┬───────────────┘
               │  compact AuthZ slice (≤1,400 tokens + 1-hop helpers)
               ▼
┌──────────────────────────────┐
│  Deterministic Rules         │  AUTHZ-001 (BOLA/IDOR)   AUTHZ-004 (Mass Assign)
│  (rules.py)                  │  AUTHZ-002 (MissingAuth) AUTHZ-005 (Weak JWT/PW)
│                              │  AUTHZ-003 (BFLA/Admin)  AUTHZ-006 (Biz Logic)
└──────────────┬───────────────┘
               │  mode: rules | slm | hybrid
               ▼
┌──────────────────────────────┐
│  Local SLM Backend           │  Apple Silicon MLX (Qwen2.5-Coder-3B + LoRA)
│  (mlx_backend / openai)      │  or any OpenAI-compatible Ollama/vLLM endpoint
└──────────────┬───────────────┘
               │
               ▼
   Table · JSON · Markdown (PR summary) · SARIF 2.1.0 (GitHub Code Scanning)
```

## Disjoint Benchmark (`data/authz_bench.json`)

Evaluated strictly offline on **Apple M4 (16 GB unified memory)** against **40 strictly disjoint held-out cases** (20 vulnerable, 20 hard negatives across FastAPI, Flask, Django, Express, and Next.js — zero ID or code overlap with `data/training_corpus.json`).

**QLoRA Experiment Log (`mlx-community/Qwen2.5-Coder-3B-Instruct-4bit`, `3.326M / 3085.939M` trainable params = `0.108%`, 8 LoRA layers, rank 8, `--mask-prompt`, `train=66 / valid=11`):**
- **v1 (`lr=1e-4`, `100` iters, verdict-first JSON):** `val_loss` bounced `1.407 -> 0.922 -> 0.983` (`train_loss 0.342`); model overfit to a `"vulnerable": false` shortcut (`F1=9.5%`).
- **v2 (`lr=2e-5`, `66` iters = 1.0 epoch, CoT-first `"reasoning"` before `"vulnerable"`):** `val_loss` fell monotonically **`1.436 -> 0.966 -> 0.893 -> 0.853`** (`train_loss 0.788`), zero collapse.

| Mode | Model | TP | FP | TN | FN | Precision | Recall | **F1** | FPR | Rule-ID Acc | Avg Latency |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rules` | Deterministic rules (`AUTHZ-001..006`) | 15 | 4 | 16 | 5 | 78.9% | 75.0% | 76.9% | **20.0%** | 70.0% | **0.00s** |
| `slm` | Base `Qwen2.5-Coder-3B-Instruct-4bit` (zero-shot) | 20 | 20 | 0 | 0 | 50.0% | 100.0% | 66.7% | 100.0% | 30.0% | 10.70s |
| `slm` | `+authlint-lora` v1 (`lr=1e-4`, verdict-first) | 1 | 0 | 20 | 19 | 100.0% | 5.0% | 9.5% | 0.0% | 0.0% | 4.40s |
| `slm` | `+authlint-lora` v2 (`lr=2e-5`, CoT-first) | 12 | 6 | 14 | 8 | 66.7% | 60.0% | 63.2% | 30.0% | 15.0% | 6.13s |
| **`hybrid`** | **Rules + `+authlint-lora` v2 (CoT-first)** | **19** | **7** | **13** | **1** | **73.1%** | **95.0%** | **82.6%** | 35.0% | **75.0%** | 6.36s |

*Key takeaway:* On this 40-case held-out set, combining deterministic rules with the CoT-first fine-tuned SLM raised **Recall by +20.0 pts** (`75.0% -> 95.0%`, missing only 1/20 bugs vs. 5/20 for rules alone) and raised **F1 to 82.6%** (+5.7 pts vs. rules, +15.9 pts vs. zero-shot base 3B).

## Real-World End-to-End Validation

Executed locally with `scripts/run_e2e_validation.py` using both `--mode rules` and `--mode hybrid --backend mlx --adapter adapters/authlint-qwen25-3b-lora` on fresh clones of two real public repositories:

### 1. `erev0s/VAmPI` (commit `9d79f9d`, OWASP API Top 10 Connexion/Flask app)
- **Files / Slices:** `11` files · `14` OpenAPI/Connexion slices
- **`rules` mode:** `6` findings · **`0` false positives**
- **`hybrid` mode:** `6` findings (`CRITICAL=3`, `HIGH=3`) · **`0` false positives** · `82.76s` · valid **SARIF 2.1.0** (`6` results)

Observed output:
```text
Authlint v0.1.0 | Mode: hybrid | Model: mlx:Qwen2.5-Coder-3B-Instruct-4bit+authlint-qwen25-3b-lora
Target: VAmPI@9d79f9d | Files: 11 | Slices: 14 | Time: 82.76s
Summary: 6 finding(s) (CRITICAL=3, HIGH=3, MEDIUM=0, LOW=0)

1. [CRITICAL] AUTHZ-003 (CWE-863) — Explicitly returns all users without checking admin status or role. [hybrid/HIGH]
   Location: api_views/users.py:19 | Route: GET /users/v1 (get_all_users)
2. [HIGH] AUTHZ-002 (CWE-862) — Missing authentication on sensitive or state-changing endpoint [rules/MEDIUM]
   Location: api_views/users.py:19 | Route: GET /users/v1 (get_all_users)
3. [CRITICAL] AUTHZ-003 (CWE-863) — Debug/privileged endpoint lacks admin role guard. [hybrid/HIGH]
   Location: api_views/users.py:24 | Route: GET /users/v1/_debug (debug)
4. [HIGH] AUTHZ-002 (CWE-862) — Missing authentication on sensitive or state-changing endpoint [rules/MEDIUM]
   Location: api_views/users.py:45 | Route: GET /users/v1/{username} (get_by_username)
5. [HIGH] AUTHZ-004 (CWE-915) — Mass assignment via admin/is_superuser/role fields [hybrid/HIGH]
   Location: api_views/users.py:52 | Route: POST /users/v1/register (register_user)
6. [CRITICAL] AUTHZ-003 (CWE-863) — Potential BFLA / missing privilege or admin role check [rules/HIGH]
   Location: api_views/users.py:206 | Route: DELETE /users/v1/{username} (delete_user)
```

### 2. `fastapi/full-stack-fastapi-template` (commit `1924503`, `backend/app/api`)
- **Files / Slices:** `9` files · `23` FastAPI slices
- **`rules` mode:** **`1` finding** (`routes/private.py:23`, `POST /private/users/` — genuinely creates a user without an auth dependency, intended for `ENVIRONMENT=local` only). **`0` false positives** across the other 22 guarded production endpoints.
- **`hybrid` mode:** `8` findings (`routes/private.py:23` real + **7 false positives** from the 3B model trained on 66 examples, e.g., flagging `GET /users/me`, `POST /login/test-token`, and `POST /users/signup`).

> This honest precision check shows why **`--mode rules` is the recommended zero-noise default in CI today**, while `--mode hybrid` with a 3B adapter is best treated as a high-recall security review assistant until trained on a larger corpus (1,500–2,500 real GHSA authz fix commits) and a 7B+ backbone.

## Quickstart

### Install
```bash
# Core (CPU-only, rules + OpenAI-compatible Ollama/vLLM/LiteLLM backend)
pip install -e .

# Apple Silicon MLX fine-tuning & local inference
pip install -e ".[mlx,dev]"
```

### Scan a Repo or PR Diff
```bash
# Fast deterministic rules (recommended for CI gates)
authlint scan ./my-api --mode rules --format table --fail-on high

# Output SARIF 2.1.0 for GitHub Code Scanning
authlint scan ./my-api --mode rules --format sarif --output authlint.sarif

# Scan only files changed relative to origin/main
authlint scan ./my-api --diff origin/main --format markdown

# Hybrid mode on Apple Silicon with your MLX QLoRA adapter
authlint scan ./my-api --mode hybrid --backend mlx --adapter adapters/authlint-qwen25-3b-lora

# Hybrid mode against private Ollama / vLLM endpoint
authlint scan ./my-api --mode hybrid --backend openai --base-url http://localhost:11434/v1 --model qwen2.5-coder:7b
```

### Extract Authorization Slices
```bash
authlint slice ./my-api
```

### Train Your Own MLX QLoRA Adapter (Apple Silicon)
```bash
./scripts/train_mlx_lora.sh
```
This exports `data/training_corpus.json` into MLX chat format (`data/generated/{train,valid}.jsonl`) and trains a 4-bit LoRA adapter into `adapters/authlint-qwen25-3b-lora/` (gitignored; never committed).

### Run the Disjoint Benchmark
```bash
authlint bench --data data/authz_bench.json --mode rules
authlint bench --data data/authz_bench.json --mode hybrid --backend mlx --adapter adapters/authlint-qwen25-3b-lora --with-rule-hints
```

### GitHub Action
```yaml
- uses: rajshah001/authlint@v0.1.0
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

## Limitations (v0.1.0)
- **Dataset scale:** The bundled training corpus (`77` cases: `66` train / `11` valid) and held-out benchmark (`40` cases) are a clean, leak-free v0.1 seed — too small for a 3B SLM to match frontier AppSec precision on unseen production frameworks (see the `full-stack-fastapi-template` false-positive result above).
- **1-hop helper resolution:** Cross-file slicing currently follows direct 1-hop helper/CRUD/middleware calls. Deep multi-hop dependency graphs and dynamic runtime permissions (OPA/Casbin/RLS policies) are not yet traced.
- **No dynamic testing:** Authlint performs static/semantic code review only; it does not send live HTTP requests or verify deployed gateway/WAF rules.
- **Weights not bundled:** LoRA adapter weights are excluded from git (`adapters/`). Run `./scripts/train_mlx_lora.sh` on Apple Silicon to reproduce locally.

## License
MIT — see [LICENSE](./LICENSE).
