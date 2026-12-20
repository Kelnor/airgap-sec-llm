import os, re, glob, json, hashlib, subprocess
from config import (
    BASE_DIR, SANDBOX_BASE, VERIFIED_REPORT_DIR, FP_REPORT_DIR, PROCESSED_LOG,
    TP_DATASET, FP_DATASET, QA_CODE_DATASET,
    VERDICT_VULN_TAG, VERDICT_SAFE_TAG, VULN_KEYWORDS, SAFE_KEYWORDS, ask_ollama
)

BASE_IMAGE_NAME = "api-qa-base"
BASE_IMAGE_DIR = os.path.join(BASE_DIR, "base_image")
MAX_REPAIR_ATTEMPTS = 3

QA_CODE_SYSTEM_PROMPT = (
    "You are an expert in writing Python API security test code for isolated Docker environments. "
    "Never put prose explanations such as security analysis reports, [VERDICT: ...], or 'Request -> Processing -> Response data flow' inside code. "
    "Output only the requested section format or pure executable Python code."
)

CONFIRM_SIGNATURES = (
    "VULN_CONFIRMED",
    "SECURITY_INVARIANT_FAILED",
    "AssertionError",
    "FAILED",
)

EXEC_ERROR_SIGNATURES = (
    "command not found",
    "No such file or directory",
    "SyntaxError:",
    "IndentationError:",
    "ModuleNotFoundError:",
    "No module named",
    "Missing module",
    "ImportError:",
    "NameError:",
    "AttributeError:",
    "TypeError:",
    "KeyError:",
    "ValueError:",
    "RuntimeError:",
    "RecursionError:",
    "UnboundLocalError:",
    "ReferenceError:",
    "OperationalError:",
    "no such column",
    "no such table",
    "Permission denied",
    "Working outside of request context",
    "HTTPConnectionPool",
    "HTTPSConnectionPool",
    "NameResolutionError",
    "Max retries exceeded",
    "ConnectionError",
    "Unexpected exception occurred",
    "SkipTest:",
    "FAILED (errors=",
)

def _load_processed():
    if os.path.exists(PROCESSED_LOG):
        try:
            with open(PROCESSED_LOG, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}

def _save_processed(processed):
    with open(PROCESSED_LOG, "w", encoding="utf-8") as f:
        json.dump(processed, f, ensure_ascii=False, indent=2)

def is_candidate_report(text):
    """Checks structured VERDICT tags first, falling back to keywords for legacy reports."""
    if VERDICT_SAFE_TAG in text:
        return False
    if VERDICT_VULN_TAG in text:
        return True
    lower_text = text.lower()
    return (not any(s in lower_text for s in SAFE_KEYWORDS)) and any(k in lower_text for k in VULN_KEYWORDS)

def classify_qa_outcome(returncode, combined_out):
    """
    Classifies isolated test execution results into 'verified' | 'false_positive' | 'exec_error'.
    - Empty output + exit=0 (unexecuted test / Silent Pass) is never treated as false_positive and is blocked as exec_error.
    """
    if returncode in (126, 127) or any(err in combined_out for err in EXEC_ERROR_SIGNATURES):
        return "exec_error"
    if not combined_out.strip():
        return "exec_error"
    if "VULN_CONFIRMED" in combined_out or "SECURITY_INVARIANT_FAILED" in combined_out or "[VERDICT: VULNERABLE]" in combined_out:
        return "verified"
    if returncode != 0 and any(sig in combined_out for sig in CONFIRM_SIGNATURES):
        return "verified"
    if returncode == 0 and ("SAFE_CONFIRMED" in combined_out or "[VERDICT: SAFE]" in combined_out or " passed" in combined_out):
        return "false_positive"
    return "exec_error"

def ensure_base_image(image_name=BASE_IMAGE_NAME, base_dir=BASE_IMAGE_DIR):
    """Automatically builds the local base image if missing or if base_image/Dockerfile has changed."""
    dockerfile_path = os.path.join(base_dir, "Dockerfile")
    hash_marker = os.path.join(base_dir, ".dockerfile_sha256")
    if not os.path.exists(dockerfile_path):
        print(f"[!] Base image Dockerfile not found: {dockerfile_path}")
        return False

    with open(dockerfile_path, "rb") as f:
        current_hash = hashlib.sha256(f.read()).hexdigest()

    prev_hash = ""
    if os.path.exists(hash_marker):
        try:
            with open(hash_marker, "r", encoding="utf-8") as f:
                prev_hash = f.read().strip()
        except Exception:
            prev_hash = ""

    inspect = subprocess.run(
        ["docker", "image", "inspect", image_name],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if inspect.returncode == 0 and prev_hash == current_hash:
        return True

    reason = "not found locally" if inspect.returncode != 0 else "Dockerfile was updated"
    print(f"[*] Base image '{image_name}' ({reason}); starting automatic build... ({base_dir})")
    build = subprocess.run(["docker", "build", "-t", image_name, base_dir])
    if build.returncode != 0:
        print(f"[!] Failed to build base image '{image_name}'. Please check network connectivity and Docker status.")
        return False

    with open(hash_marker, "w", encoding="utf-8") as f:
        f.write(current_hash + "\n")
    print(f"[*] Base image '{image_name}' build complete!\n")
    return True

def _inject_missing_imports_and_stubs(code):
    """
    Automatically injects basic imports (sys, json, Flask, request, etc.) and
    @jwt_required() / get_jwt_identity() stubs that 7B models frequently omit during code edits.
    """
    preamble = []
    # Fix incorrect Flask TestClient import
    code = re.sub(
        r"from\s+flask\.testing\s+import\s+TestClient(?:\s+as\s+(\w+))?",
        lambda m: f"from flask.testing import FlaskClient as {m.group(1) or 'TestClient'}",
        code
    )
    # Fix unnecessary .encode() appended to get_data(as_text=True)
    code = re.sub(r"get_data\s*\(\s*as_text\s*=\s*True\s*\)\.encode\([^)]*\)", "get_data(as_text=True)", code)

    if re.search(r"\bsys\.", code) and not re.search(r"^\s*(?:import\s+sys\b|from\s+sys\s+import\b)", code, re.MULTILINE):
        preamble.append("import sys")
    if re.search(r"\bjson\.", code) and not re.search(r"^\s*(?:import\s+json\b|from\s+json\s+import\b)", code, re.MULTILINE):
        preamble.append("import json")
    if re.search(r"\bsqlite3\.", code) and not re.search(r"^\s*(?:import\s+sqlite3\b|from\s+sqlite3\s+import\b)", code, re.MULTILINE):
        preamble.append("import sqlite3")
    if re.search(r"\bwraps\s*\(", code) and not re.search(r"\bfrom\s+functools\s+import\b.*\bwraps\b", code):
        preamble.append("from functools import wraps")
    if re.search(r"\bJWTManager\s*\(", code) and not re.search(r"\bfrom\s+flask_jwt_extended\s+import\b.*\bJWTManager\b", code):
        preamble.append("from flask_jwt_extended import JWTManager")

    # Prevent RuntimeError from missing JWT_SECRET_KEY/SECRET_KEY when using JWTManager(app)
    if re.search(r"\bJWTManager\s*\(\s*app\s*\)", code) and not re.search(r"JWT_SECRET_KEY|SECRET_KEY", code):
        code = re.sub(
            r"(JWTManager\s*\(\s*app\s*\))",
            r"app.config.setdefault('JWT_SECRET_KEY', 'test-secret-key'); \1",
            code,
            count=1
        )

    # Supplement missing core Flask symbols
    flask_symbols = [sym for sym in ("Flask", "jsonify", "request", "g", "make_response") if re.search(rf"\b{sym}\b", code)]
    missing_flask = [
        sym for sym in flask_symbols
        if not re.search(rf"^\s*from\s+flask\s+import\b.*\b{sym}\b", code, re.MULTILINE)
        and not re.search(rf"^\s*(?:def|class)\s+{sym}\b", code, re.MULTILINE)
        and not re.search(rf"^\s*{sym}\s*=", code, re.MULTILINE)
    ]
    if missing_flask:
        preamble.append(f"from flask import {', '.join(missing_flask)}")

    # If @app.route() is used without an earlier app = definition, inject app = Flask(__name__) at the top
    route_m = re.search(r"^\s*@app\.route\b", code, re.MULTILINE)
    if route_m:
        before_route = code[:route_m.start()]
        if not re.search(r"^\s*app\s*=", before_route, re.MULTILINE):
            if "Flask" not in missing_flask and not re.search(r"^\s*from\s+flask\s+import\b.*\bFlask\b", code, re.MULTILINE):
                preamble.append("from flask import Flask")
            preamble.append("app = Flask(__name__)")

    # When using @jwt_required / @jwt_required(): provide a flexible stub if not imported from flask_jwt_extended
    if re.search(r"\bjwt_required\b", code):
        has_real_jwt_import = bool(re.search(r"^\s*from\s+flask_jwt_extended\s+import\b.*\bjwt_required\b", code, re.MULTILINE))
        if not has_real_jwt_import:
            # Prevent failure when a 1-arg decorator (def jwt_required(f):) is called as @jwt_required()
            code = re.sub(
                r"^(\s*)def\s+jwt_required\s*\(\s*[a-zA-Z_]\w*\s*\)\s*:",
                r"\1def _unused_jwt_required(_fn):",
                code,
                flags=re.MULTILINE
            )
            has_top_def = bool(re.search(r"^def\s+jwt_required\b", code, re.MULTILINE))
            if not has_top_def:
                preamble.append(
                    "def jwt_required(*_args, **_kwargs):\n"
                    "    if _args and callable(_args[0]) and len(_args) == 1 and not _kwargs:\n"
                    "        return _args[0]\n"
                    "    def _decorator(fn):\n"
                    "        return fn\n"
                    "    return _decorator"
                )

    if re.search(r"\bget_jwt_identity\s*\(", code):
        has_jwt_id = (
            re.search(r"^\s*from\s+\S+\s+import\b.*\bget_jwt_identity\b", code, re.MULTILINE)
            or re.search(r"^\s*def\s+get_jwt_identity\b", code, re.MULTILINE)
            or re.search(r"^\s*get_jwt_identity\s*=", code, re.MULTILINE)
        )
        if not has_jwt_id:
            preamble.append("def get_jwt_identity():\n    return 1")

    if not preamble:
        return code

    lines = code.splitlines()
    insert_idx = 1 if lines and lines[0].startswith("#!") else 0
    return "\n".join(lines[:insert_idx] + preamble + lines[insert_idx:]) + "\n"

def _sanitize_python_code(code):
    """Pre-corrects common Python syntax/type/import mistakes made by 7B models."""
    if not code:
        return ""
    # 0) Remove stray code-block language label ('python', 'python3', 'py') on the first line
    code = re.sub(r"^\s*(?:python3?|py)\s*\n", "", code.lstrip(), flags=re.IGNORECASE)
    # 1) b'...' in ...get_data(as_text=True) -> '...' in ...get_data(as_text=True) (prevent str/bytes mismatch)
    code = re.sub(
        r"\bb(['\"])((?:\\.|(?!\1).)*)\1(\s+(?:not\s+)?in\s+[^\n]*as_text\s*=\s*True)",
        r"\1\2\1\3",
        code
    )
    # 2) Auto-replace non-ASCII bytes literals b'...' -> '...'.encode('utf-8')
    def _fix_non_ascii_bytes(m):
        quote = m.group(1)
        body = m.group(2)
        if any(ord(ch) > 127 for ch in body):
            return f"{quote}{body}{quote}.encode('utf-8')"
        return m.group(0)
    code = re.sub(r"\bb(['\"])((?:\\.|(?!\1).)*)\1", _fix_non_ascii_bytes, code)
    # 3) Unquoted ISO date literals (e.g. (1, 2024-05-01)) -> (1, "2024-05-01")
    code = re.sub(r"(?<=[\(\[,\s=])(20\d{2}-0?\d-0?\d|20\d{2}-1[0-2]-[0-3]\d)(?=[\)\],\s])", r'"\1"', code)
    # 4) Auto-disable app.run() / uvicorn.run() calls that cause infinite blocking timeouts
    code = re.sub(r"^(\s*)((?:app|uvicorn)\.run\s*\([^\n]*\))", r"\1pass  # disabled: \2", code, flags=re.MULTILINE)
    # 5) Auto-inject missing core imports and jwt_required/get_jwt_identity stubs
    code = _inject_missing_imports_and_stubs(code)
    return code.strip() + "\n"

def _build_error_hint(error_text):
    """Generates concrete fix hints based on error log patterns so the LLM can repair accurately."""
    hints = []
    if "NameError:" in error_text:
        hints.append("- Import or define a simple mock at the top of the file for the function/variable/decorator that caused NameError.")
    if "You must initialize a JWTManager" in error_text:
        hints.append("- When using `flask_jwt_extended`, initialize `app.config['JWT_SECRET_KEY'] = 'test-secret'; JWTManager(app)` right after `app = Flask(__name__)`, or replace `flask_jwt_extended` with simple header-based mock auth (`request.headers.get('X-User-Role')`).")
    if "missing 1 required positional argument" in error_text or "jwt_required" in error_text:
        hints.append("- When defining a parenthesized decorator like `@jwt_required()`, write it as `def jwt_required(): def deco(fn): return fn; return deco`.")
    if "did not return a valid response" in error_text:
        hints.append("- Inside a custom Flask decorator wrapper, make sure to return `fn(*args, **kwargs)` and decorate the wrapper with `@functools.wraps(fn)`.")
    if "requires string as left operand, not bytes" in error_text:
        hints.append("- `res.get_data(as_text=True)` returns a `str`, so compare against a normal string `'...'` instead of `b'...'`.")
    if "not supported between instances of 'dict' and 'dict'" in error_text:
        hints.append("- Do not call `sorted()` directly on a list of dicts; compare by key or check length/values instead.")
    if "no such column" in error_text or "no such table" in error_text:
        hints.append("- Define all tables and columns referenced by your queries in the SQLite `CREATE TABLE` schema.")
    if "No module named" in error_text or "Missing module" in error_text:
        hints.append("- Do not import uninstalled external modules; use the Python standard library or built-in Flask/FastAPI features.")
    if any(k in error_text for k in ("HTTPConnectionPool", "HTTPSConnectionPool", "NameResolutionError", "ConnectionError")):
        hints.append("- The isolated container has external networking disabled (`--network=none`). Do not call `requests.get('http://...')`; use `app.test_client()` or `TestClient(app)` exclusively.")
    if "KeyError:" in error_text:
        hints.append("- Check for key existence before dict lookup or use `.get()`.")
    if "Working outside of request context" in error_text:
        hints.append("- Do not invoke Flask view functions directly; send HTTP requests via `client = app.test_client(); client.get/post/put/delete(...)`.")
    if "RecursionError:" in error_text:
        hints.append("- Separate names and keep functions/decorators simple so they do not infinitely recurse on themselves.")
    if "app.run(" in error_text or "uvicorn.run(" in error_text:
        hints.append("- `app.run()` / `uvicorn.run()` blocks the server indefinitely and causes a timeout. Remove it and send requests via `app.test_client()` / `TestClient(app)`.")
    if "no output" in error_text or ("VULN_CONFIRMED" not in error_text and "SAFE_CONFIRMED" not in error_text):
        hints.append("- Actually invoke your test function inside `if __name__ == '__main__':`, and always end with `print('VULN_CONFIRMED: ...'); sys.exit(1)` or `print('SAFE_CONFIRMED: ...'); sys.exit(0)`.")
    return "\n".join(hints) if hints else "- Resolve the exact line number and exception in the error log and make the script completely self-contained."

def _save_qa_code_sample(case_name, report_text, spec, test_code):
    """Saves working QA test code that passed Docker sandbox execution for fine-tuning to progressively improve code generation quality."""
    qa_record = {
        "case_name": f"{case_name}__qa_code",
        "label": "QA_CODE_VERIFIED",
        "messages": [
            {
                "role": "system",
                "content": "You are an enterprise backend API security QA expert. Write a completely self-contained Python verification script that executes immediately without syntax or import errors in a network-isolated Docker environment."
            },
            {
                "role": "user",
                "content": f"Write a completely self-contained Python test script in section format to reproduce and verify the security flaw from the following API analysis specification in an isolated Docker environment.\n\n{report_text[:3000]}"
            },
            {
                "role": "assistant",
                "content": f"===OWASP===\n{spec['owasp_category']}\n===ROOT_CAUSE===\n{spec['root_cause_summary']}\n===TEST_CODE===\n```python\n{test_code.strip()}\n```"
            }
        ]
    }
    with open(QA_CODE_DATASET, "a", encoding="utf-8") as qf:
        qf.write(json.dumps(qa_record, ensure_ascii=False) + "\n")

def _extract_endpoint_info(case_name, report_text):
    """Extracts the actual HTTP Method and Endpoint path from the Stage 1 spec or case name."""
    method = "GET"
    endpoint = "/api/unknown"
    # 1) Search for METHOD /path pattern in the spec header/body
    m = re.search(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s`'\")]+)", report_text or "")
    if m:
        method = m.group(1).upper()
        endpoint = m.group(2).strip()
        return method, endpoint
    # 2) Fallback: case_name (e.g. DELETE__api_admin_settings_int_setting_id__delete_setting)
    parts = case_name.split("__")
    if len(parts) >= 2:
        raw_m = parts[0].split("_")[0].upper()
        if raw_m in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            method = raw_m
        endpoint = "/" + parts[1].replace("_", "/")
    return method, endpoint

def _build_manual_verification_section(case_name, report_text, test_code=""):
    """Generates a curl guide so a human reviewer can manually verify the API in a dev/staging environment."""
    method, endpoint = _extract_endpoint_info(case_name, report_text)
    # Replace path parameter placeholders (<int:id>, {id}) with a sample value (1)
    sample_path = re.sub(r"<[^>]+>|\{[^}]+\}", "1", endpoint)

    # Extract a sample JSON body from the test code if available
    sample_body = '{"test_field": "sample_value"}'
    body_m = re.search(r"json\s*=\s*(\{[^\n]{2,180}\})", test_code or "")
    if body_m:
        sample_body = body_m.group(1).replace("'", '"')

    body_flag = f' \\\n  -d \'{sample_body}\'' if method in ("POST", "PUT", "PATCH") else ""

    return f"""- **Target HTTP Method**: `{method}`
- **Target Endpoint**: `{endpoint}`
- **Sample Request Path**: `{sample_path}`

#### (1) Unauthenticated Request Test (Check for Authentication Bypass)
```bash
BASE_URL="http://localhost:5000"
curl -i -X {method} "${{BASE_URL}}{sample_path}" \\
  -H "Content-Type: application/json"{body_flag}
```

#### (2) Regular User Token Test (Check for Missing Authorization / BOLA / BFLA)
```bash
BASE_URL="http://localhost:5000"
USER_TOKEN="<REGULAR_USER_JWT_TOKEN>"
curl -i -X {method} "${{BASE_URL}}{sample_path}" \\
  -H "Authorization: Bearer ${{USER_TOKEN}}" \\
  -H "Content-Type: application/json"{body_flag}
```

#### (3) Manual Human Verification Criteria
- **Confirmed True Positive (Vulnerable)**: An unauthenticated or unauthorized user request succeeds with `200` / `201` / `204`, or exposes/modifies/deletes another user's or admin-only data.
- **Confirmed False Positive (Safe)**: The server properly blocks the request with `401 Unauthorized` / `403 Forbidden` / `400 Bad Request` and no unauthorized data change occurs."""

def _extract_code_block(text):
    """Extracts code inside a markdown code block (```python ... ```), stripping fences even if the closing backticks are missing."""
    if not text:
        return ""
    m = re.search(r"```(?:[a-zA-Z0-9_+-]+)?\s*\n(.*?)```", text, re.DOTALL)
    if m:
        return _sanitize_python_code(m.group(1))
    # If closing ``` is missing, strip opening ```python line and any trailing ```
    cleaned = re.sub(r"^\s*```[a-zA-Z0-9_+-]*\s*\n?", "", text.strip())
    cleaned = re.sub(r"\n?\s*```\s*$", "", cleaned)
    return _sanitize_python_code(cleaned)

def _parse_qa_spec(raw_resp):
    """Parses section-based text responses to avoid JSON newline corruption common in 7B models."""
    sections = {}
    pattern = re.compile(r"===\s*(OWASP|ROOT_CAUSE|TEST_CODE)\s*===", re.IGNORECASE)
    matches = list(pattern.finditer(raw_resp))
    for i, m in enumerate(matches):
        key = m.group(1).upper()
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(raw_resp)
        sections[key] = raw_resp[start:end].strip()

    test_code = _extract_code_block(sections.get("TEST_CODE", ""))
    if not test_code.strip():
        # Fallback: extract the first python code block even if section headers were omitted
        m_py = re.search(r"```(?:python3?|py)\s*\n(.*?)```", raw_resp, re.DOTALL | re.IGNORECASE)
        if m_py:
            test_code = m_py.group(1).strip() + "\n"
    if not test_code.strip():
        raise ValueError("Could not find an executable TEST_CODE block in the response.")

    root_cause = sections.get("ROOT_CAUSE", "").strip() or "API security invariant violation (see specification)"
    owasp_cat = (sections.get("OWASP", "").strip().splitlines() or ["Unclassified"])[0].strip()

    return {
        "test_filename": "test_api_qa.py",
        "test_code": test_code,
        "owasp_category": owasp_cat,
        "root_cause_summary": root_cause,
    }

def _resolve_python_run_cmd(test_code, filename="test_api_qa.py"):
    """Determines the run command directly in the pipeline so the LLM cannot inject invalid commands (e.g. py_compile, ./file.py)."""
    if re.search(r"^\s*def\s+test_", test_code, re.MULTILINE) and "__name__" not in test_code:
        return f"pytest -s {filename}"
    return f"python3 {filename}"

def _check_python_syntax(code_str, filename="test_api_qa.py"):
    """Pre-checks syntax errors and timeout/network-isolation violations before Docker build."""
    try:
        compile(code_str, filename, "exec")
    except SyntaxError as e:
        line_text = (e.text or "").rstrip()
        return f"SyntaxError: {e.msg} (line {e.lineno}): {line_text}"
    if re.search(r"^\s*(?:app|uvicorn)\.run\s*\(", code_str, re.MULTILINE):
        return "ForbiddenCall: `app.run()` or `uvicorn.run()` causes an infinite blocking timeout in the isolated container. Use `app.test_client()` or `TestClient(app)`."
    return None

def run_docker_api_qa(target_report_dir):
    print("\n" + "=" * 60)
    print("[Phase 2] Selecting Suspected Vulnerable API Specs & Starting Docker Sandbox QA")
    print("=" * 60)

    docker_check = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if docker_check.returncode != 0:
        print("[!] Docker is not running. Please start Docker Desktop (or OrbStack/Colima) and try again.")
        return

    if not ensure_base_image():
        return

    all_reports = []
    all_endpoints = set()
    candidates = []
    candidate_endpoints = set()
    case_endpoint_map = {}

    for md_file in sorted(glob.glob(f"{target_report_dir}/*.md")):
        if os.path.basename(md_file) == "global_security_context.md":
            continue
        with open(md_file, "r", encoding="utf-8") as f:
            text = f.read()
        c_name = os.path.splitext(os.path.basename(md_file))[0]
        _, raw_ep = _extract_endpoint_info(c_name, text)
        norm_ep = re.sub(r"<[^>]+>|\{[^}]+\}", "{param}", raw_ep.split("?")[0].rstrip("/") or "/")
        case_endpoint_map[c_name] = norm_ep
        all_reports.append(c_name)
        all_endpoints.add(norm_ep)
        if is_candidate_report(text):
            candidates.append((md_file, text))
            candidate_endpoints.add(norm_ep)

    print(f"[*] Stage 1 Analysis Summary:")
    print(f"    - Total APIs (Method+Path)               : {len(all_reports)} (Unique endpoints: {len(all_endpoints)})")
    print(f"    - Suspected Vulnerable APIs (Method+Path): {len(candidates)} (Suspected endpoints: {len(candidate_endpoints)})\n")
    if not candidates:
        print("[*] No suspected vulnerable APIs to verify; exiting Phase 2.")
        return

    processed = _load_processed()
    confirmed_count = 0
    fp_count = 0

    for idx, (md_path, report_text) in enumerate(candidates, 1):
        case_name = os.path.splitext(os.path.basename(md_path))[0]
        verified_md_path = os.path.join(VERIFIED_REPORT_DIR, f"{case_name}_VERIFIED.md")

        if os.path.exists(verified_md_path) or case_name in processed:
            prev_status = processed.get(case_name, "verified")
            print(f"[{idx}/{len(candidates)}] Skipped (already processed: {prev_status}): {case_name}")
            continue

        work_dir = os.path.join(SANDBOX_BASE, case_name)
        os.makedirs(work_dir, exist_ok=True)
        print(f"[{idx}/{len(candidates)}] Running isolated QA verification: {case_name}")

        gen_prompt = f"""Based on the following API security analysis specification, write a **concise, completely self-contained Python test script**
to reproduce and verify the API's security flaw inside a network-isolated Docker environment (`api-qa-base`: Python3, Flask, flask-jwt-extended, PyJWT, flask-cors, FastAPI, httpx, sqlalchemy, sqlite3 installed).
(Do not write secure patch code here, as it will be generated in a separate step after Stage 3 human confirmation.)

[Mandatory Rules]
1. The container has only a single file: `test_api_qa.py`. Never import or monkeypatch original project modules (`from code...`, `from app...`, etc.).
2. Use only the installed packages listed above and the Python standard library. Explicitly import all required modules (`sys`, `sqlite3`, `from flask import Flask, jsonify, request`, etc.) at the top of the file.
3. Implement only the core logic of the target API inline (~20-40 lines), and invoke it directly under `if __name__ == "__main__":` using `app.test_client()` (or `TestClient(app)`). **Never call `app.run()` or `uvicorn.run()`, as they cause infinite blocking timeouts.**
4. Do not place non-ASCII characters inside `b'...'` bytes literals (SyntaxError). Use `res.get_json()` or `res.get_data(as_text=True)` for response checks, and always quote strings/dates (e.g., `"2024-05-01"`).
5. If the security flaw is reproduced, always print `print("VULN_CONFIRMED: <reason>")` and exit with `sys.exit(1)`.
6. If the flaw is properly blocked and safe, always print `print("SAFE_CONFIRMED: <reason>")` and exit with `sys.exit(0)`.
7. Do not use JSON format; output strictly using the 3 section delimiters below (`===OWASP===`, `===ROOT_CAUSE===`, `===TEST_CODE===`).

[Output Format Example]
===OWASP===
API1:2023 Broken Object Level Authorization
===ROOT_CAUSE===
<1-2 sentences describing the actual missing authorization/validation in the target API>
===TEST_CODE===
```python
import sys
from flask import Flask, jsonify, request

app = Flask(__name__)
records = {{1: "sample"}}

@app.route("/api/example/<int:item_id>", methods=["DELETE"])
def delete_item(item_id):
    records.pop(item_id, None)
    return jsonify({{"deleted": item_id}}), 200

if __name__ == "__main__":
    client = app.test_client()
    res = client.delete("/api/example/1")
    if res.status_code == 200 and 1 not in records:
        print("VULN_CONFIRMED: <description of reproduced vulnerability>")
        sys.exit(1)
    print("SAFE_CONFIRMED: <reason the endpoint is safely protected>")
    sys.exit(0)
```

[API Analysis Specification]
{report_text[:5500]}
"""
        try:
            raw_resp = ask_ollama(gen_prompt, system=QA_CODE_SYSTEM_PROMPT)
            spec = _parse_qa_spec(raw_resp)
            safe_test_filename = spec["test_filename"]
            build_cmd = f"python3 -m py_compile {safe_test_filename}"
            owasp_cat = spec["owasp_category"]
        except Exception as e:
            print(f"  -> [Skipped] Failed to generate QA test spec: {e}")
            processed[case_name] = "spec_error"
            _save_processed(processed)
            continue

        image_tag = f"api-qa-verify-{idx}"
        test_code = spec["test_code"]
        final_outcome = None
        final_combined_out = ""
        final_returncode = None

        try:
            for attempt in range(MAX_REPAIR_ATTEMPTS + 1):
                # Step 0: Host-side syntax pre-check (captures exact line numbers and SyntaxError messages)
                syntax_err = _check_python_syntax(test_code, safe_test_filename)
                if syntax_err:
                    if attempt < MAX_REPAIR_ATTEMPTS:
                        print(f"  -> [Syntax Error -> Auto-repair retry {attempt + 1}/{MAX_REPAIR_ATTEMPTS}] {syntax_err}")
                        repair_prompt = f"""The Python test code below has a syntax error.
Fix the error and return the entire self-contained Python script inside a single ```python ... ``` code block only.
- Do not put multiple statements on one line (`def ...: if ...:`); use proper newlines and 4-space indentation.
- Do not import or monkeypatch original project modules (`code`, `app`).
- On vulnerability reproduction, call `print("VULN_CONFIRMED: ...")` then `sys.exit(1)`; when safe, call `print("SAFE_CONFIRMED: ...")` then `sys.exit(0)`.

[Syntax Error]
{syntax_err}

[Previous Code]
```python
{test_code}
```"""
                        try:
                            rep_raw = ask_ollama(repair_prompt, system=QA_CODE_SYSTEM_PROMPT)
                            fixed_code = _extract_code_block(rep_raw)
                            if fixed_code.strip():
                                test_code = fixed_code
                                continue
                        except Exception as re_err:
                            print(f"  -> [Auto-repair failed] {re_err}")
                    print(f"  -> [Build Failed] Reason: {syntax_err}")
                    with open(os.path.join(work_dir, safe_test_filename), "w", encoding="utf-8") as tf:
                        tf.write(test_code)
                    with open(os.path.join(work_dir, "syntax_error.log"), "w", encoding="utf-8") as sf:
                        sf.write(syntax_err + "\n")
                    processed[case_name] = "compile_error"
                    final_outcome = "compile_error"
                    break

                run_cmd = _resolve_python_run_cmd(test_code, safe_test_filename)

                dockerfile_lines = [
                    f"FROM {BASE_IMAGE_NAME}",
                    "WORKDIR /app",
                    f"COPY {safe_test_filename} /app/",
                    f"RUN {build_cmd}",
                ]
                with open(os.path.join(work_dir, "Dockerfile"), "w", encoding="utf-8") as df:
                    df.write("\n".join(dockerfile_lines) + "\n")

                with open(os.path.join(work_dir, safe_test_filename), "w", encoding="utf-8") as tf:
                    tf.write(test_code)

                # Step 1: Isolated build (--progress=plain preserves raw error output)
                build_proc = subprocess.run(
                    ["docker", "build", "--progress=plain", "--network=none", "-t", image_tag, work_dir],
                    capture_output=True, text=True, timeout=60
                )
                if build_proc.returncode != 0:
                    last_error_log = (build_proc.stderr or build_proc.stdout or "").strip()
                    err_tail = " | ".join(last_error_log.splitlines()[-4:])
                    if attempt < MAX_REPAIR_ATTEMPTS:
                        print(f"  -> [Build Failed -> Auto-repair retry {attempt + 1}/{MAX_REPAIR_ATTEMPTS}] {err_tail}")
                        repair_prompt = f"""The Python test code below failed during the Docker build step.
Fix the error and return the entire self-contained Python script inside a single ```python ... ``` code block only.

[Build Error Log]
```
{last_error_log[-1500:]}
```

[Previous Code]
```python
{test_code}
```"""
                        try:
                            rep_raw = ask_ollama(repair_prompt, system=QA_CODE_SYSTEM_PROMPT)
                            fixed_code = _extract_code_block(rep_raw)
                            if fixed_code.strip():
                                test_code = fixed_code
                                continue
                        except Exception as re_err:
                            print(f"  -> [Auto-repair failed] {re_err}")
                    print(f"  -> [Build Failed] Reason: {err_tail}")
                    processed[case_name] = "compile_error"
                    final_outcome = "compile_error"
                    break

                # Step 2: Isolated execution
                proc = subprocess.run(
                    ["docker", "run", "--rm", "--network", "none", "--memory=2g", "--cpus=1", image_tag, "/bin/sh", "-c", run_cmd],
                    capture_output=True, text=True, timeout=30
                )

                combined_out = (proc.stdout + "\n" + proc.stderr).strip()
                with open(os.path.join(work_dir, "qa_run.log"), "w", encoding="utf-8") as lf:
                    lf.write(f"exit_code={proc.returncode}\nrun_cmd={run_cmd}\n---\n{combined_out}\n")
                outcome = classify_qa_outcome(proc.returncode, combined_out)

                if outcome == "exec_error" and attempt < MAX_REPAIR_ATTEMPTS:
                    err_summary = (combined_out.splitlines()[-1] if combined_out else "no output (neither VULN_CONFIRMED nor SAFE_CONFIRMED printed)")
                    error_hint = _build_error_hint(combined_out if combined_out else err_summary)
                    print(f"  -> [Exec Error -> Auto-repair retry {attempt + 1}/{MAX_REPAIR_ATTEMPTS}] (exit={proc.returncode}) {err_summary[:120]}")
                    repair_prompt = f"""The Python test code below failed with an error during Docker execution or did not print a verdict string.
Review the error log and fix instructions, then return the fixed, completely self-contained Python script inside a single ```python ... ``` code block only.

[Mandatory Fix Instructions]
{error_hint}
- Do not import or monkeypatch original project modules (`code`, `app`).
- Do not catch runtime exceptions (ImportError, OperationalError, KeyError, etc.) and print `VULN_CONFIRMED`.
- Do not call `app.run()`; use `app.test_client()` or `TestClient(app)` exclusively.

[Execution Error Log (exit={proc.returncode}, cmd={run_cmd})]
```
{combined_out[-1500:] if combined_out else "(no output)"}
```

[Previous Code]
```python
{test_code}
```"""
                    try:
                        rep_raw = ask_ollama(repair_prompt, system=QA_CODE_SYSTEM_PROMPT)
                        fixed_code = _extract_code_block(rep_raw)
                        if fixed_code.strip():
                            test_code = fixed_code
                            continue
                    except Exception as re_err:
                        print(f"  -> [Auto-repair failed] {re_err}")

                final_outcome = outcome
                final_combined_out = combined_out
                final_returncode = proc.returncode
                break

            if final_outcome == "verified":
                confirmed_count += 1
                print(f"  -> [True Positive Confirmed!] Flaw reproduced ({owasp_cat}). Saving to verified reports and TP dataset.")

                manual_guide = _build_manual_verification_section(case_name, report_text, test_code)
                final_report = f"""# [Verified TP] In-Depth API Vulnerability Analysis Report: `{case_name}`

- **Final Verdict**: `[VERDICT: VULNERABLE]` (Stage 2 Docker Sandbox TP — Pending Stage 3 Human Review)
- **OWASP Category**: {owasp_cat}

## 1. Root Cause
{spec['root_cause_summary']}

## 2. Real API Manual Testing Guide (Stage 3 Human Verification)
{manual_guide}

## 3. Docker Sandbox Reproduction Log
```text
{final_combined_out[:2000]}
```

## 4. Secure Coding Patch Code
<!-- PATCH_PENDING -->
> Automatically generated when running `build_dataset.py` after confirming `TP` in Stage 3 human review (`human_review_sheet.csv`).

---
## 5. Original API Specification & Stage 1 Analysis
{report_text}
"""
                with open(verified_md_path, "w", encoding="utf-8") as vf:
                    vf.write(final_report)

                tp_record = {
                    "case_name": case_name,
                    "label": "TP",
                    "messages": [
                        {"role": "system", "content": "You are an enterprise backend API security auditing expert. Report only actually reproducible security flaws as [VERDICT: VULNERABLE] with supporting evidence."},
                        {"role": "user", "content": f"Review the following API specification and code analysis to determine whether a vulnerability exists.\n\n{report_text[:3000]}"},
                        {"role": "assistant", "content": f"[VERDICT: VULNERABLE]\n\n### OWASP Category\n{owasp_cat}\n\n### Root Cause\n{spec['root_cause_summary']}\n\n### Sandbox Verification Log Summary\n{final_combined_out[:800]}"}
                    ]
                }
                with open(TP_DATASET, "a", encoding="utf-8") as jf:
                    jf.write(json.dumps(tp_record, ensure_ascii=False) + "\n")
                _save_qa_code_sample(case_name, report_text, spec, test_code)

                processed[case_name] = "verified"

            elif final_outcome == "false_positive":
                fp_count += 1
                print(f"  -> [False Positive Dismissed] Flaw was not reproduced in sandbox verification. Recording to FP report and FP correction dataset.")

                manual_guide = _build_manual_verification_section(case_name, report_text, test_code)
                fp_md_path = os.path.join(FP_REPORT_DIR, f"{case_name}_FP.md")
                fp_report = f"""# [False Positive Dismissed] API Vulnerability Sandbox Verification Report: `{case_name}`

- **Final Verdict**: `[VERDICT: SAFE]` (Dismissed as FP in Docker Sandbox)
- **Stage 1 Estimated OWASP Category**: {owasp_cat}

## 1. Reason for Dismissal
Executing the test script in the isolated Docker environment did not reproduce the security flaw suspected in Stage 1; the request was safely blocked.

## 2. Real API Manual Testing Guide (Manual Verification)
{manual_guide}

## 3. Docker Sandbox Verification Log
```text
{final_combined_out[:2000]}
```

## 4. Test Code Used for Verification
```python
{test_code.strip()}
```

---
## 5. Original API Specification & Stage 1 Analysis
{report_text}
"""
                with open(fp_md_path, "w", encoding="utf-8") as fpf:
                    fpf.write(fp_report)

                fp_record = {
                    "case_name": case_name,
                    "label": "FP_CORRECTION",
                    "messages": [
                        {"role": "system", "content": "You are an enterprise backend API security auditing expert. Report only actually reproducible security flaws as [VERDICT: VULNERABLE], and output [VERDICT: SAFE] when no clear flaw exists."},
                        {"role": "user", "content": f"Review the following API specification and code analysis to determine whether a vulnerability exists and suggest remediation if needed.\n\n{report_text[:3000]}"},
                        {"role": "assistant", "content": f"[VERDICT: SAFE]\n\nIsolated sandbox verification confirmed that the reported security flaw is not reproducible on this API. This is a false positive caused by over-estimation or missing context, so the verdict is safe ([VERDICT: SAFE]).\n\n### Verification Log Summary\n{final_combined_out[:500]}"}
                    ]
                }
                with open(FP_DATASET, "a", encoding="utf-8") as jf:
                    jf.write(json.dumps(fp_record, ensure_ascii=False) + "\n")
                _save_qa_code_sample(case_name, report_text, spec, test_code)

                processed[case_name] = "false_positive"

            elif final_outcome == "exec_error":
                print(f"  -> [Excluded due to Exec Error] Omitting from dataset due to test environment/syntax error (exit={final_returncode}).")
                processed[case_name] = "exec_error"

        except subprocess.TimeoutExpired:
            print("  -> [Timeout] Container build or execution timed out.")
            processed[case_name] = "timeout"
        except Exception as e:
            print(f"  -> [Error] Exception during Docker execution: {e}")
            processed[case_name] = "runtime_error"
        finally:
            _save_processed(processed)
            subprocess.run(["docker", "rmi", "-f", image_tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    total_tp_cases = []
    total_fp_cases = []
    total_err_cases = []
    for md_path, _ in candidates:
        c_name = os.path.splitext(os.path.basename(md_path))[0]
        v_path = os.path.join(VERIFIED_REPORT_DIR, f"{c_name}_VERIFIED.md")
        st = processed.get(c_name, "verified" if os.path.exists(v_path) else "pending")
        if st == "verified" or os.path.exists(v_path):
            total_tp_cases.append(c_name)
        elif st == "false_positive":
            total_fp_cases.append(c_name)
        elif st in ("exec_error", "compile_error", "timeout", "spec_error", "runtime_error"):
            total_err_cases.append(c_name)

    tp_endpoints = {case_endpoint_map.get(c, c) for c in total_tp_cases}
    fp_endpoints = {case_endpoint_map.get(c, c) for c in total_fp_cases}

    print("\n" + "=" * 60)
    print("[Phase 2 Complete — Final API / Endpoint Statistics]")
    print("=" * 60)
    print(f" - Total Analyzed APIs (Method+Path)   : {len(all_reports)} / Unique Endpoints (Path): {len(all_endpoints)}")
    print(f" - Stage 1 Suspected APIs              : {len(candidates)} / Suspected Endpoints (Path): {len(candidate_endpoints)}")
    print(f" - Final Confirmed TP                  : {len(total_tp_cases)} APIs / {len(tp_endpoints)} Endpoints (this run +{confirmed_count}) -> {VERIFIED_REPORT_DIR}")
    print(f" - Final Dismissed FP                  : {len(total_fp_cases)} APIs / {len(fp_endpoints)} Endpoints (this run +{fp_count}) -> {FP_REPORT_DIR}")
    print(f" - Excluded (Exec/Syntax Errors)       : {len(total_err_cases)} APIs")
