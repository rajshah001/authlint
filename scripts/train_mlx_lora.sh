#!/usr/bin/env bash
set -euo pipefail

MODEL="${MODEL:-mlx-community/Qwen2.5-Coder-7B-Instruct-4bit}"
DATA_DIR="${DATA_DIR:-data/generated}"
CORPUS="${CORPUS:-data/training_corpus.json}"
ADAPTER_DIR="${ADAPTER_DIR:-adapters/authlint-qwen25-7b-lora}"
NUM_LAYERS="${NUM_LAYERS:-8}"
LR="${LR:-2e-5}"
MAX_SEQ="${MAX_SEQ:-1408}"
PYTHON="${PYTHON:-.venv/bin/python}"

echo "[1/2] Exporting MLX chat JSONL dataset from ${CORPUS} -> ${DATA_DIR}"
"${PYTHON}" -m authlint.cli export-dataset --corpus "${CORPUS}" --out-dir "${DATA_DIR}"

# Default ITERS to ~1.0 epoch of train.jsonl when not explicitly overridden
TRAIN_COUNT=$(wc -l < "${DATA_DIR}/train.jsonl" | tr -d ' ')
ITERS="${ITERS:-$TRAIN_COUNT}"
SAVE_EVERY=$(( ITERS / 2 ))
if [ "${SAVE_EVERY}" -lt 20 ]; then SAVE_EVERY="${ITERS}"; fi
EVAL_EVERY=$(( ITERS / 3 ))
if [ "${EVAL_EVERY}" -lt 20 ]; then EVAL_EVERY="${ITERS}"; fi

echo "[2/2] Training MLX QLoRA adapter on ${MODEL} (iters=${ITERS}, layers=${NUM_LAYERS}, lr=${LR}, max_seq=${MAX_SEQ})"
rm -rf "${ADAPTER_DIR}"
mkdir -p "${ADAPTER_DIR}"
"${PYTHON}" -m mlx_lm lora \
  --model "${MODEL}" \
  --train \
  --data "${DATA_DIR}" \
  --fine-tune-type lora \
  --mask-prompt \
  --num-layers "${NUM_LAYERS}" \
  --batch-size 1 \
  --iters "${ITERS}" \
  --val-batches -1 \
  --learning-rate "${LR}" \
  --steps-per-report 15 \
  --steps-per-eval "${EVAL_EVERY}" \
  --save-every "${SAVE_EVERY}" \
  --max-seq-length "${MAX_SEQ}" \
  --grad-checkpoint \
  --adapter-path "${ADAPTER_DIR}" \
  --seed 42

echo "Done! Adapter saved to ${ADAPTER_DIR}"
