import os, sys, json, time, signal, urllib.request, urllib.error

def register_interrupt_handler():
    def handle_sigint(sig, frame):
        print("\n\n[!] Operation interrupted immediately by user request (Control + C).")
        print("[*] All API specifications, verification results, and training data completed so far have been safely saved.")
        sys.exit(0)
    signal.signal(signal.SIGINT, handle_sigint)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TARGET_DIR = os.path.join(BASE_DIR, "raw_reports")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
SANDBOX_BASE = os.path.join(BASE_DIR, "sandbox_runs")
PROCESSED_LOG = os.path.join(SANDBOX_BASE, "processed_cases.json")

# Fine-tuning asset paths (True Positive + False Positive correction datasets)
FINETUNE_DIR = os.path.join(BASE_DIR, "API_Fine_Tuning")
VERIFIED_REPORT_DIR = os.path.join(FINETUNE_DIR, "verified_reports")
FP_REPORT_DIR = os.path.join(FINETUNE_DIR, "false_positive_reports")
FINETUNE_DATASET_DIR = os.path.join(FINETUNE_DIR, "dataset")
TP_DATASET = os.path.join(FINETUNE_DATASET_DIR, "tp_samples.jsonl")
FP_DATASET = os.path.join(FINETUNE_DATASET_DIR, "fp_corrections.jsonl")
QA_CODE_DATASET = os.path.join(FINETUNE_DATASET_DIR, "qa_code_samples.jsonl")
HUMAN_DATASET = os.path.join(FINETUNE_DATASET_DIR, "human_verified.jsonl")
HUMAN_REVIEW_CSV = os.path.join(FINETUNE_DIR, "human_review_sheet.csv")
MERGED_DATASET = os.path.join(FINETUNE_DATASET_DIR, "merged_train.jsonl")

for d in [TARGET_DIR, REPORT_DIR, SANDBOX_BASE, VERIFIED_REPORT_DIR, FP_REPORT_DIR, FINETUNE_DATASET_DIR]:
    os.makedirs(d, exist_ok=True)

# Language/framework-agnostic backend source + API specification extensions
TARGET_EXTS = (
    ".py", ".js", ".ts", ".mjs", ".cjs",
    ".java", ".kt", ".scala",
    ".go", ".php", ".rb", ".cs", ".rs",
    ".yaml", ".yml", ".json", ".graphql", ".gql", ".proto"
)

IGNORE_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
    "target", "bin", "obj", "vendor", "test", "tests", "__tests__", "spec",
    "doc", "docs", "migrations", "static", "public", "assets", ".idea", ".vscode"
}

MAX_FILE_BYTES = 500000      # Allow files up to 500KB (larger files are auto-split into chunks)
CHUNK_MAX_CHARS = 12000      # Safe chunk size per LLM call (~3,500-4,500 tokens)
HANDLER_WINDOW_CHARS = 10000 # Max handler code window extracted per API in Phase 1B

# Structured verdict tags
VERDICT_VULN_TAG = "[VERDICT: VULNERABLE]"
VERDICT_SAFE_TAG = "[VERDICT: SAFE]"

# Legacy/fallback keywords (focused on OWASP API Top 10)
VULN_KEYWORDS = [
    "bola", "idor", "broken object level", "broken function level", "bfla",
    "auth bypass", "authentication bypass", "missing authorization", "missing auth",
    "mass assignment", "ssrf",
    "sql injection", "sqli", "command injection", "nosql injection",
    "path traversal", "rate limit", "sensitive data exposure", "excessive data exposure",
    "jwt", "cors", "csrf", "xxe", "ssti", "open redirect"
]
SAFE_KEYWORDS = ["no vulnerabilities found", "no security issues", "safe api", "properly protected"]

OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_MODEL = "whiterabbit-api"
OLLAMA_TIMEOUT = 180

def ask_ollama(prompt, model=DEFAULT_MODEL, response_format=None, timeout=OLLAMA_TIMEOUT, retries=2, system=None):
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    body = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"num_predict": 2048}
    }
    if response_format:
        body["format"] = response_format

    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"})

    last_err = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:
                return json.loads(res.read().decode("utf-8"))["message"]["content"]
        except urllib.error.HTTPError as e:
            err_body = ""
            try:
                err_body = e.read().decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            last_err = f"{e} | {err_body}" if err_body else e
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            last_err = e
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"Ollama call failed ({retries + 1} attempts): {last_err}")
