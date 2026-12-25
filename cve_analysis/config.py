import os, sys, json, time, signal, urllib.request, urllib.error

def register_interrupt_handler():
    def handle_sigint(sig, frame):
        print("\n\n[!] Operation interrupted immediately by user request (Control + C).")
        print("[*] All analysis reports and verification data completed so far have been safely saved.")
        sys.exit(0)
    signal.signal(signal.SIGINT, handle_sigint)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TARGET_DIR = os.path.join(BASE_DIR, "raw_reports")
RESULT_DIR = os.path.join(BASE_DIR, "results")
SANDBOX_BASE = os.path.join(BASE_DIR, "sandbox_runs")
VERIFIED_REPORT_DIR = os.path.join(BASE_DIR, "verified_reports")
FP_REPORT_DIR = os.path.join(BASE_DIR, "false_positive_reports")
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
TP_RAW_DATASET = os.path.join(DATASET_DIR, "tp_cve_samples.jsonl")
FP_DATASET = os.path.join(DATASET_DIR, "fp_cve_corrections.jsonl")
HUMAN_DATASET = os.path.join(DATASET_DIR, "human_verified_cve.jsonl")
HUMAN_REVIEW_CSV = os.path.join(BASE_DIR, "human_review_sheet.csv")
VERIFIED_DATASET = os.path.join(DATASET_DIR, "verified_cve_train.jsonl")
PROCESSED_LOG = os.path.join(SANDBOX_BASE, "processed_cases.json")

for d in [TARGET_DIR, RESULT_DIR, SANDBOX_BASE, VERIFIED_REPORT_DIR, FP_REPORT_DIR, DATASET_DIR]:
    os.makedirs(d, exist_ok=True)

# Exclude standalone header (.h) files since missing implementations often cause false positives
TARGET_EXTS = (".py", ".js", ".ts", ".java", ".go", ".c", ".cpp", ".php", ".rb", ".rs")
IGNORE_DIRS = {".git", "node_modules", "venv", "__pycache__", "dist", "build", "test", "tests", "doc", "docs", "fuzz"}
MAX_FILE_BYTES = 20000

# Structured verdict tags (preferred for new analysis reports)
VERDICT_VULN_TAG = "[VERDICT: VULNERABLE]"
VERDICT_SAFE_TAG = "[VERDICT: SAFE]"

# Legacy report compatibility keyword filters
VULN_KEYWORDS = ["buffer overflow", "use-after-free", "null pointer", "out-of-bounds", "injection", "bounds check", "memory leak"]
SAFE_KEYWORDS = ["no vulnerabilities found", "no security issues", "safe code"]

OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_MODEL = "whiterabbit-cve"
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
