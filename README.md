# Security LLM Workspace

A security vulnerability analysis workspace that integrates a local LLM (`WhiteRabbitNeo-V3-7B` + `Ollama`), **Docker-isolated dynamic verification (Sandbox QA)**, **manual human verification (Human-in-the-Loop)**, and **automated LoRA/QLoRA fine-tuning and redeployment**.

- **API Security Analysis Pipeline (`api_analysis/`)**: Automatically discovers API endpoints from multi-language/multi-framework backend code, performs Stage 1 static analysis → Stage 2 Docker-isolated dynamic verification → Stage 3 manual human review (`human_review_sheet.csv`) → secure patch generation exclusively for confirmed True Positives (TP) → training dataset construction.
- **CVE Source Code Analysis Pipeline (`cve_analysis/`)**: Performs Stage 1 static analysis of memory and security flaws in C/C++/Rust/Python source code, and Stage 2 verification of crash reproducibility inside an isolated Docker environment (AddressSanitizer / unit tests).
- **Fine-Tuning & Redeployment Pipeline (`fintuning_pipeline/`)**: Automatically detects NVIDIA GPU (Unsloth QLoRA) or Apple Silicon (MLX LoRA) environments to fine-tune models on verified datasets, patches the GGUF template, and immediately redeploys to Ollama.

---

## Project Structure

```text
airgap-sec-llm/
├── README.md
├── boot_warmup.sh                          # Waits for Ollama startup and pins the model in memory
│
├── api_analysis/                           # [Track 1] Backend API security analysis & HITL pipeline
│   ├── config.py                           # Paths, extensions, Ollama API, and shared settings
│   ├── api_discoverer.py                   # Phase 1A: API route discovery and global security context extraction
│   ├── api_spec_auditor.py                 # Phase 1B: Per-API specification and Stage 1 static vulnerability analysis
│   ├── docker_api_qa.py                    # Phase 2 : Docker-isolated dynamic verification (TP/FP triage, auto error recovery)
│   ├── run_api_audit.py                    # Entrypoint for running the full API analysis pipeline
│   ├── base_image/
│   │   └── Dockerfile                      # Multi-runtime base image for API sandbox verification (api-qa-base)
│   ├── prompts/
│   │   └── Modelfile                       # Ollama model definition for whiterabbit-api
│   └── API_Fine_Tuning/
│       ├── human_review.py                 # Export/apply CSV for Stage 3 manual human review
│       └── build_dataset.py                # CSV-based report organization, TP patch generation, balanced dataset build
│
├── cve_analysis/                           # [Track 2] Source code CVE static & dynamic analysis pipeline
│   ├── config.py                           # Paths, target extensions, and Ollama API settings
│   ├── static_auditor.py                   # Phase 1 : Static source code vulnerability analysis
│   ├── docker_qa.py                        # Phase 2 : Docker-isolated ASan/unit-test crash reproduction
│   ├── human_review.py                     # Phase 3 : Backfill test code, export/apply CSV human review
│   ├── run_cve_audit.py                    # Entrypoint for running the full CVE analysis pipeline
│   ├── base_image/
│   │   └── Dockerfile                      # Build/runtime base image for CVE sandbox verification (sec-qa-base)
│   └── prompts/
│       └── Modelfile                       # Ollama model definition for whiterabbit-cve
│
└── fintuning_pipeline/                     # [Track 3] Automated fine-tuning & Ollama redeployment
    ├── train_and_deploy.sh                 # One-click script: dataset snapshot → auto GPU detection training → Ollama deploy
    ├── train_qlora.py                      # Unsloth/TRL QLoRA training for NVIDIA CUDA (WSL/Linux)
    ├── train_mlx.py                        # MLX LoRA training and merging for Apple Silicon (macOS)
    └── patch_gguf_template.py              # In-place GGUF ChatML template patch to prevent Ollama crashes
```

---

## Prerequisites

- **OS**: Linux / Windows WSL2 (NVIDIA GPU) or macOS (Apple Silicon)
- **Python**: 3.10 or higher
- **Docker**: Docker Engine / Docker Desktop (for running isolated verification containers)
- **Ollama**: Local LLM inference and model deployment (`http://localhost:11434`)
- **Fine-Tuning Packages** (required for retraining):
  - NVIDIA GPU: `unsloth`, `trl`, `peft`, `datasets`, `torch`
  - Apple Silicon: `mlx-lm`

---

## Quick Start

### 1. Install Ollama & Set Up WhiteRabbitNeo

This workspace supports **Ubuntu Linux (including NVIDIA DGX Spark / CUDA servers)**, **Windows WSL2 (NVIDIA GPU)**, and **macOS (Apple Silicon)**.

#### Option A: Ubuntu Linux (NVIDIA DGX Spark / CUDA Workstation)

1. **Verify NVIDIA GPU & Docker**:
   ```bash
   nvidia-smi
   docker info
   ```
   > On **NVIDIA DGX Spark** (GB10 Grace Blackwell, `arm64` Ubuntu), Ollama natively supports Linux `arm64` with CUDA acceleration and unified memory.

2. **Install and start Ollama**:
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   sudo systemctl enable --now ollama
   curl -s http://localhost:11434/api/tags
   ```

3. **Create the WhiteRabbitNeo models**:
   ```bash
   # API security analysis model
   ollama create whiterabbit-api -f api_analysis/prompts/Modelfile

   # CVE source code analysis model
   ollama create whiterabbit-cve -f cve_analysis/prompts/Modelfile
   ```

4. *(Optional)* **Keep the model pinned in GPU memory** and install QLoRA fine-tuning dependencies:
   ```bash
   ./boot_warmup.sh
   python3 -m venv .venv && source .venv/bin/activate
   pip install torch unsloth trl peft datasets
   ```

---

#### Option B: Windows WSL2 (Ubuntu + NVIDIA GPU)

1. **Prerequisites on Windows**:
   - Install the latest **NVIDIA Driver for Windows** (do **not** install a separate Linux NVIDIA driver inside WSL2).
   - Install **Docker Desktop** and enable **Settings → Resources → WSL Integration** for your Ubuntu distro.

2. **Verify GPU & Docker inside WSL2 Ubuntu**:
   ```bash
   nvidia-smi
   docker info
   ```

3. **Install Ollama inside WSL2** *(recommended so `http://localhost:11434` works seamlessly with both auditing and `train_qlora.py`)*:
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ollama serve &
   ```
   > If you prefer running Ollama on the Windows host instead, enable `networkingMode=mirrored` in `%USERPROFILE%\.wslconfig` (or update `OLLAMA_URL` in `config.py` to your Windows host IP).

4. **Create the WhiteRabbitNeo models**:
   ```bash
   ollama create whiterabbit-api -f api_analysis/prompts/Modelfile
   ollama create whiterabbit-cve -f cve_analysis/prompts/Modelfile
   ```

5. *(Optional)* **Install QLoRA fine-tuning packages** inside WSL2:
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install torch unsloth trl peft datasets
   ```

---

#### Option C: macOS (Apple Silicon)

1. **Install Ollama & Docker** (Docker Desktop, OrbStack, or Colima):
   ```bash
   brew install ollama
   ollama serve &
   ```

2. **Create the WhiteRabbitNeo models**:
   ```bash
   ollama create whiterabbit-api -f api_analysis/prompts/Modelfile
   ollama create whiterabbit-cve -f cve_analysis/prompts/Modelfile
   ```

3. *(Optional)* **Install MLX LoRA fine-tuning package**:
   ```bash
   pip3 install mlx-lm
   ```

---

#### Air-Gapped / Offline Model Import

By default, the `Modelfile` pulls `WhiteRabbitNeo-V3-7B-GGUF:Q4_K_M` directly from Hugging Face (`hf.co/...`). In an air-gapped environment without internet access:

1. Download the GGUF file (e.g., `WhiteRabbitNeo-V3-7B-Q4_K_M.gguf`) on an internet-connected machine and transfer it to the target host.
2. Replace the `FROM` line in `api_analysis/prompts/Modelfile` and `cve_analysis/prompts/Modelfile` with the local file path:
   ```dockerfile
   FROM /path/to/WhiteRabbitNeo-V3-7B-Q4_K_M.gguf
   ```
3. Run `ollama create whiterabbit-api -f api_analysis/prompts/Modelfile` and `ollama create whiterabbit-cve -f cve_analysis/prompts/Modelfile`.

---

### 2. Run the API Security Analysis Pipeline (`api_analysis/`)

#### Step 1. Place Target Project and Run Stage 1 / Stage 2 Automated Analysis
Place the backend source code folder to analyze under `api_analysis/raw_reports/<project_name>/` and run:

```bash
cd api_analysis
python3 run_api_audit.py
```

- **Phase 1A (`api_discoverer.py`)**: Detects routes/endpoints and summarizes global authentication & middleware context.
- **Phase 1B (`api_spec_auditor.py`)**: Generates per-API specifications and performs Stage 1 static vulnerability analysis (`[VERDICT: VULNERABLE]` / `[VERDICT: SAFE]`).
- **Phase 2 (`docker_api_qa.py`)**: Dynamically reproduces suspected vulnerable APIs in an external-network-disabled (`--network=none`) Docker container to separate initial TP/FP findings (up to 3 automatic syntax/runtime error recovery retries). To reduce LLM overhead, patch code is not generated at this stage.

#### Step 2. Stage 3 Manual Human Verification (Human-in-the-Loop)
Export Stage 1/2 verification results into a review sheet (`human_review_sheet.csv`):

```bash
python3 API_Fine_Tuning/human_review.py export
```

Open the generated `api_analysis/API_Fine_Tuning/human_review_sheet.csv`, verify each entry in a real environment, and fill in the following columns:
- `human_verdict`: `TP` (confirmed real vulnerability) / `FP` (false positive / safe) / `ERROR` (analysis or verification error) / `INVALID` (hallucinated API)
- `human_owasp`: Confirmed OWASP API category (optional)
- `human_reason`: Verification rationale, such as actual `curl` test results

#### Step 3. Organize Reports, Generate TP-Only Patch Code, and Build Dataset
```bash
python3 API_Fine_Tuning/build_dataset.py
```

Running `build_dataset.py` automatically performs the following:
1. Reads `human_review_sheet.csv` and keeps only `TP` items in `API_Fine_Tuning/verified_reports/` (promoting/moving them if needed).
2. Moves `FP` / `ERROR` / `INVALID` items to `API_Fine_Tuning/false_positive_reports/`.
3. Opens only the **confirmed TP reports (`.md`)** remaining in `verified_reports/` and uses the LLM to generate and append **secure coding patch code** (automatically skips reports that already have patch code).
4. Balances and merges human golden labels (`human_verified.jsonl`, weighted 2x) with AI TP/FP/QA_CODE samples to build `API_Fine_Tuning/dataset/merged_train.jsonl`.

---

### 3. Run the CVE Source Code Analysis Pipeline (`cve_analysis/`)

#### Step 1. Place Target Project and Run Stage 1 / Stage 2 Automated Analysis
Place the target open-source/project folder under `cve_analysis/raw_reports/<project_name>/` and run:

```bash
cd cve_analysis
python3 run_cve_audit.py
```

- **Phase 1 (`static_auditor.py`)**: Lets you choose the target directory scope and performs static source code vulnerability analysis.
- **Phase 2 (`docker_qa.py`)**: Compiles and runs suspected reports inside the isolated `sec-qa-base` Docker container (`clang -fsanitize=address,undefined`, etc.), embedding the **verification test code**, **build/run commands**, and **manual reproduction guide** directly inside `verified_reports/*_VERIFIED.md` (and `false_positive_reports/*_FP.md`).

#### Step 2. Stage 3 Manual Human Verification (Human-in-the-Loop)
```bash
# (Optional) Backfill verification test code from sandbox_runs/ into reports generated by older runs
python3 human_review.py backfill

# Export Stage 2 findings to human_review_sheet.csv
python3 human_review.py export
```

Inspect the verification test code inside each `verified_reports/*_VERIFIED.md` (reproduce via the embedded Docker or local command), fill in `human_verdict` (`TP` / `FP` / `ERROR` / `INVALID`), `human_cwe`, and `human_reason` in `cve_analysis/human_review_sheet.csv`, then apply:

```bash
python3 human_review.py apply
```

This keeps confirmed `TP` reports in `verified_reports/`, moves `FP`/`ERROR`/`INVALID` reports to `false_positive_reports/`, and rebuilds `dataset/verified_cve_train.jsonl` with 2x-weighted human golden labels overriding AI auto-labels.

---

### 4. Model Fine-Tuning and Ollama Redeployment (`fintuning_pipeline/`)

```bash
cd fintuning_pipeline

# Train and redeploy the API model (automatically invokes build_dataset.py)
./train_and_deploy.sh api

# Train and redeploy the CVE model
./train_and_deploy.sh cve
```

- **Automatic Environment Detection**: Automatically selects `train_mlx.py` on macOS Apple Silicon or `train_qlora.py` on NVIDIA CUDA GPUs.
- **GGUF Template Patching**: Uses `patch_gguf_template.py` to patch `tojson` Jinja templates in-place with a safe ChatML template, preventing Ollama `llama-server` crashes.
- **Automated Deployment**: Immediately updates the `whiterabbit-api` or `whiterabbit-cve` model via `ollama create`.

---

## Key Design Highlights

1. **Minimized LLM Load via Stage Separation**
   - Stage 1 (static analysis) and Stage 2 (Docker dynamic verification) focus strictly on **True Positive (TP) vs. False Positive (FP) triage**.
   - Secure patch code is generated in `build_dataset.py` **only for final TP items** that pass Stage 3 human verification.
2. **Safe Docker-Isolated Execution**
   - All dynamic verification containers run isolated with `--network=none`, `--memory=2g`, `--cpus=1`, and `--rm`, and temporary images are automatically removed after each test.
3. **Continuous Self-Improvement (Closed-Loop Fine-Tuning)**
   - Final human verdicts (`HUMAN_TP` / `HUMAN_FP` / `HUMAN_INVALID`) override AI auto-labels and are trained with higher weight, reducing the false positive rate with each iteration.
