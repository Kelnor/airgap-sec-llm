import os, re, json, time
from config import HANDLER_WINDOW_CHARS, ask_ollama

def make_api_report_filename(api_entry):
    method = re.sub(r"[^A-Za-z0-9]+", "_", api_entry.get("method", "ANY")).strip("_") or "ANY"
    path_clean = re.sub(r"[^A-Za-z0-9._-]+", "_", api_entry.get("path", "root")).strip("_") or "root"
    handler_clean = re.sub(r"[^A-Za-z0-9._-]+", "_", api_entry.get("handler", "handler")).strip("_") or "handler"
    name = f"{method}__{path_clean}__{handler_clean}"
    return name[:140] + ".md"

def extract_handler_slice(source_code, api_entry, max_chars=HANDLER_WINDOW_CHARS):
    """Accurately extracts the target API handler body and preceding decorators even from large files."""
    if len(source_code) <= max_chars:
        return source_code

    handler = (api_entry.get("handler") or "").strip()
    path = (api_entry.get("path") or "").strip()

    pos = -1
    if handler and handler != "unknown":
        m = re.search(rf"\b(def|async\s+def|function|func|public|private|protected)\s+{re.escape(handler)}\b", source_code)
        if m:
            pos = m.start()
        else:
            pos = source_code.find(handler)

    if pos == -1 and path:
        # Search using static prefix to accommodate parameter syntax differences ({id} vs <int:id> vs :id)
        static_prefix = re.split(r"[\{<:]", path)[0].rstrip("/")
        if static_prefix:
            pos = source_code.find(static_prefix)

    if pos == -1:
        return source_code[:max_chars]

    # Leave leading margin since decorators/route declarations typically sit within 600 chars above the function
    start = max(0, pos - 800)
    end = min(len(source_code), start + max_chars)
    return source_code[start:end]

def run_api_spec_audit(discovery_info):
    project = discovery_info["project"]
    project_report_dir = discovery_info["project_report_dir"]
    inventory_path = discovery_info["inventory_path"]
    global_context = discovery_info["global_context"]

    with open(inventory_path, "r", encoding="utf-8") as f:
        inventory = json.load(f)

    apis = inventory.get("apis", [])
    if not apis:
        print("[Info] No APIs extracted; skipping Phase 1B (specification generation).")
        return project_report_dir

    print("\n" + "=" * 60)
    print(f"[Phase 1B] Starting per-API specification & security audit (total {len(apis)}) -> {project_report_dir}")
    print("=" * 60 + "\n")

    for idx, api in enumerate(apis, 1):
        filename = make_api_report_filename(api)
        out_file = os.path.join(project_report_dir, filename)
        label = f"{api['method']} {api['path']} ({api['handler']})"

        if os.path.exists(out_file):
            print(f"[{idx}/{len(apis)}] Skipped (spec already complete): {label}")
            continue

        full_path = api.get("full_path", "")
        if not os.path.exists(full_path):
            print(f"[{idx}/{len(apis)}] Skipped (source file missing): {full_path}")
            continue

        with open(full_path, "r", encoding="utf-8", errors="ignore") as sf:
            full_code = sf.read().strip()

        code_slice = extract_handler_slice(full_code, api)

        start_time = time.time()
        print(f"[{idx}/{len(apis)}] Auditing spec & security: {label} ...", end=" ", flush=True)

        prompt = f"""Write a **detailed API specification** and **in-depth security vulnerability analysis** for the following API endpoint.

[Project]: {project}
[Target API]: {api['method']} {api['path']}
[Handler]: {api['handler']}
[Source File]: {api['rel_path']}
[Global Security / Middleware Context]:
{global_context[:2000]}

[Target Handler Source Code]:
```
{code_slice}
```

[Output Format]
1. Output either `[VERDICT: VULNERABLE]` or `[VERDICT: SAFE]` on the very first line of your response.
2. Include all of the following sections:
   - `## 1. Basic API Specification` (Method, Path, Handler, functional description, authentication/authorization requirements)
   - `## 2. Request / Response Schema` (Path/Query/Header/Body parameters, types, validation status, key responses)
   - `## 3. Data Flow` (Request intake -> AuthN/AuthZ -> Validation/Business logic -> DB/External calls -> Response)
   - `## 4. Security Vulnerability Analysis (OWASP API Top 10)` (Describe only flaws that actually exist in the code; do not misreport already-implemented validation or early-return checks as missing. Do not write secure patch code here, as it will be generated separately after Stage 3 human review)
"""
        try:
            answer_text = ask_ollama(prompt)
        except Exception as e:
            print(f"Failed ({e})")
            continue

        header = (
            f"# API Specification & Security Analysis: `{api['method']} {api['path']}`\n\n"
            f"- **Project**: `{project}`\n"
            f"- **Source File**: `{api['rel_path']}`\n"
            f"- **Handler**: `{api['handler']}`\n\n"
        )
        with open(out_file, "w", encoding="utf-8") as rf:
            rf.write(header + answer_text + "\n")

        elapsed = time.time() - start_time
        print(f"Done ({elapsed:.1f}s)")

    return project_report_dir
