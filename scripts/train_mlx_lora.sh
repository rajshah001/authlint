#!/usr/bin/env bash
set -euo pipefail

MODEL="${MODEL:-mlx-community/Qwen2.5-Coder-3B-Instruct-4bit}"
DATA_DIR="${DATA_DIR:-data/generated}"
CORPUS="${CORPUS:-data/training_corpus.json}"
ADAPTER_DIR="${ADAPTER_DIR:-adapters/authlint-qwen25-3b-lora}"
ITERS="${ITERS:-66}"
NUM_LAYERS="${NUM_LAYERS:-8}"
LR="${LR:-2e-5}"
MAX_SEQ="${MAX_SEQ:-1536}"
PYTHON="${PYTHON:-.venv/bin/python}"

echo "[1/2] Exporting MLX chat JSONL dataset from ${CORPUS} -> ${DATA_DIR}"
"${PYTHON}" -m authlint.cli export-dataset --corpus "${CORPUS}" --out-dir "${DATA_DIR}"

echo "[2/2] Training MLX QLoRA adapter on ${MODEL} (iters=${ITERS}, layers=${NUM_LAYERS}, lr=${LR})"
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
  --steps-per-report 11 \
  --steps-per-eval 22 \
  --save-every 33 \
  --max-seq-length "${MAX_SEQ}" \
  --grad-checkpoint \
  --adapter-path "${ADAPTER_DIR}" \
  --seed 42

echo "Done! Adapter saved to ${ADAPTER_DIR}"
