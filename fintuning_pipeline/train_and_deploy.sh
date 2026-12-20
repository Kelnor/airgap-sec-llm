#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./train_and_deploy.sh        (default: api -> train and redeploy whiterabbit-api)
#   ./train_and_deploy.sh api    (train and redeploy the API security model)
#   ./train_and_deploy.sh cve    (train and redeploy the CVE security model)

TARGET="${1:-api}"
WORKSPACE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIPE_DIR="${WORKSPACE_DIR}/fintuning_pipeline"
STAMP="$(date +%Y%m%d_%H%M%S)"

if [[ "${TARGET}" == "api" ]]; then
  MODEL_NAME="whiterabbit-api"
  DATASET_SRC="${WORKSPACE_DIR}/api_analysis/API_Fine_Tuning/dataset/merged_train.jsonl"
  MODELFILE_SRC="${WORKSPACE_DIR}/api_analysis/prompts/Modelfile"
  echo "============================================================"
  echo "[Step 1] Refreshing API Fine-Tuning Dataset (build_dataset.py)"
  echo "============================================================"
  python3 "${WORKSPACE_DIR}/api_analysis/API_Fine_Tuning/build_dataset.py"
elif [[ "${TARGET}" == "cve" ]]; then
  MODEL_NAME="whiterabbit-cve"
  DATASET_SRC="${WORKSPACE_DIR}/cve_analysis/dataset/verified_cve_train.jsonl"
  MODELFILE_SRC="${WORKSPACE_DIR}/cve_analysis/prompts/Modelfile"
else
  echo "[!] Unsupported target: ${TARGET} (please specify api or cve)"
  exit 1
fi

if [[ ! -s "${DATASET_SRC}" ]]; then
  echo "[!] Training dataset is empty or does not exist: ${DATASET_SRC}"
  exit 1
fi

MERGED_SNAPSHOT="${PIPE_DIR}/merged_dataset/${MODEL_NAME}_${STAMP}.jsonl"
ADAPTER_DIR="${PIPE_DIR}/adapters/${MODEL_NAME}_${STAMP}"
BUILD_DIR="${PIPE_DIR}/builds/${MODEL_NAME}_${STAMP}"
mkdir -p "${PIPE_DIR}/merged_dataset" "${ADAPTER_DIR}" "${BUILD_DIR}"
cp "${DATASET_SRC}" "${MERGED_SNAPSHOT}"

SAMPLE_COUNT="$(wc -l < "${MERGED_SNAPSHOT}")"
echo "[*] Saved training dataset snapshot: ${MERGED_SNAPSHOT} (${SAMPLE_COUNT} samples)"

echo ""
echo "============================================================"
echo "[Step 2] Detecting Environment & Running LoRA Fine-Tuning (${MODEL_NAME})"
echo "============================================================"
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"

if [[ "${OS_NAME}" == "Darwin" && "${ARCH_NAME}" == "arm64" ]]; then
  echo "[*] Detected macOS Apple Silicon -> running MLX LoRA pipeline"
  python3 "${PIPE_DIR}/train_mlx.py" \
    --dataset "${MERGED_SNAPSHOT}" \
    --adapter-dir "${ADAPTER_DIR}" \
    --build-dir "${BUILD_DIR}"
elif command -v nvidia-smi >/dev/null 2>&1; then
  echo "[*] Detected NVIDIA GPU -> running QLoRA pipeline"
  nvidia-smi --query-gpu=name,memory.total --format=csv,noheader
  python3 "${PIPE_DIR}/train_qlora.py" \
    --dataset "${MERGED_SNAPSHOT}" \
    --adapter-dir "${ADAPTER_DIR}" \
    --build-dir "${BUILD_DIR}"
else
  echo "[!] No supported GPU (NVIDIA CUDA or Apple Silicon) detected."
  exit 1
fi

echo ""
echo "============================================================"
echo "[Step 3] Deploying Ollama Model (${MODEL_NAME})"
echo "============================================================"
# Unsloth saves GGUF under ${BUILD_DIR}_gguf, so search both paths
GGUF_FILE="$(find "${BUILD_DIR}" "${BUILD_DIR}_gguf" -maxdepth 2 -name "*.gguf" 2>/dev/null | head -n 1 || true)"
DEPLOY_MODELFILE="${BUILD_DIR}/Modelfile"

if [[ -n "${GGUF_FILE}" ]]; then
  echo "[*] Detected generated GGUF file: ${GGUF_FILE}"
  python3 "${PIPE_DIR}/patch_gguf_template.py" "${GGUF_FILE}"
  {
    echo "FROM ${GGUF_FILE}"
    grep -v '^FROM ' "${MODELFILE_SRC}"
  } > "${DEPLOY_MODELFILE}"
  echo "[*] Generated deployment Modelfile: ${DEPLOY_MODELFILE}"
  ollama create "${MODEL_NAME}" -f "${DEPLOY_MODELFILE}"
elif [[ -f "${BUILD_DIR}/config.json" || -f "${BUILD_DIR}/fused_model/config.json" ]]; then
  SAFETENSORS_DIR="${BUILD_DIR}"
  [[ -f "${BUILD_DIR}/fused_model/config.json" ]] && SAFETENSORS_DIR="${BUILD_DIR}/fused_model"
  echo "[*] Detected merged Safetensors model: ${SAFETENSORS_DIR} (deploying with Ollama int4 quantization)"
  {
    echo "FROM ${SAFETENSORS_DIR}"
    grep -v '^FROM ' "${MODELFILE_SRC}"
  } > "${DEPLOY_MODELFILE}"
  echo "[*] Generated deployment Modelfile: ${DEPLOY_MODELFILE}"
  ollama create -q int4 "${MODEL_NAME}" -f "${DEPLOY_MODELFILE}"
else
  echo "[!] Could not find a deployable GGUF or merged Safetensors model in: ${BUILD_DIR}"
  exit 1
fi

echo ""
echo "============================================================"
echo "[Done] ${MODEL_NAME} model update complete!"
echo "============================================================"
ollama list | grep -E "NAME|${MODEL_NAME}" || true
