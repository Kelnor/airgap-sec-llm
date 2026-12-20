import os, re, sys, json, time
from config import TARGET_DIR, REPORT_DIR, TARGET_EXTS, IGNORE_DIRS, MAX_FILE_BYTES, CHUNK_MAX_CHARS, ask_ollama

# Language/framework-agnostic heuristic patterns for detecting API routes and specifications
API_ROUTE_PATTERNS = [
    # Python (FastAPI, Flask, Django, DRF, Starlette, Sanic)
    re.compile(r"@\w+\.(get|post|put|delete|patch|options|head|route|api_route)\s*\(", re.I),
    re.compile(r"\b(path|re_path|url)\s*\(\s*['\"]", re.I),
    re.compile(r"\b(APIView|ViewSet|ModelViewSet|GenericAPIView)\b"),
    # JS/TS (Express, Fastify, Koa, NestJS, Next.js API routes)
    re.compile(r"\b(app|router|fastify|server)\.(get|post|put|delete|patch|all|use)\s*\(\s*['\"/]", re.I),
    re.compile(r"@(Get|Post|Put|Delete|Patch|Controller|RequestMapping)\s*\("),
    re.compile(r"export\s+(async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\b"),
    # Java / Kotlin (Spring, JAX-RS)
    re.compile(r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping|RestController|Path)\b"),
    # Go (net/http, Gin, Echo, Fiber, Chi, Mux)
    re.compile(r"\b(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)\s*\(\s*\"/"),
    # PHP (Laravel, Symfony, Slim)
    re.compile(r"Route::(get|post|put|delete|patch|any|match|apiResource)\s*\(", re.I),
    re.compile(r"#\[Route\s*\("),
    # Ruby (Rails, Sinatra)
    re.compile(r"\b(get|post|put|patch|delete|resources?)\s+['\"/:]"),
    # C# (ASP.NET Core)
    re.compile(r"\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route|ApiController)\b"),
    # Rust (Actix-web, Rocket, Axum)
    re.compile(r"#\[(get|post|put|delete|patch)\s*\("),
    re.compile(r"\.route\s*\(\s*\"/"),
    # GraphQL / gRPC / OpenAPI
    re.compile(r"\b(type\s+Query|type\s+Mutation|rpc\s+\w+\s*\()"),
    re.compile(r"^\s*[\"']?(openapi|swagger)[\"']?\s*:", re.M | re.I),
]

SECURITY_CONTEXT_NAME_HINTS = (
    "common", "main.", "app.", "server.", "index.", "program.", "startup.",
    "security", "auth", "middleware", "filter", "guard", "interceptor", "jwt", "cors"
)

CHUNK_BOUNDARY_RE = re.compile(
    r"^\s*(@\w+\.|@Get|@Post|@Put|@Delete|@Patch|@RequestMapping|def\s+|async\s+def\s+|"
    r"function\s+|export\s+|func\s+|public\s+|# ===|// ===)"
)

def split_code_into_chunks(code, max_chars=CHUNK_MAX_CHARS):
    """Safely splits large source files along route/function boundaries."""
    if len(code) <= max_chars:
        return [code]

    lines = code.splitlines(keepends=True)
    chunks = []
    buf = []
    buf_len = 0

    for line in lines:
        if buf_len >= int(max_chars * 0.75) and CHUNK_BOUNDARY_RE.match(line):
            chunks.append("".join(buf))
            buf = [line]
            buf_len = len(line)
        elif buf_len + len(line) > max_chars and buf:
            chunks.append("".join(buf))
            buf = [line]
            buf_len = len(line)
        else:
            buf.append(line)
            buf_len += len(line)

    if buf:
        chunks.append("".join(buf))
    return chunks

def is_api_candidate_file(full_path):
    """Heuristically determines whether a source or OpenAPI/GraphQL/gRPC file contains API endpoints."""
    ext = os.path.splitext(full_path)[1].lower()
    try:
        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(MAX_FILE_BYTES)
    except OSError:
        return False

    if ext in (".json", ".yaml", ".yml"):
        return bool(re.search(r"[\"']?(openapi|swagger)[\"']?\s*:", content, re.I) and "paths" in content)

    return any(p.search(content) for p in API_ROUTE_PATTERNS)

def is_security_context_file(rel_path):
    lower_path = rel_path.lower()
    ext = os.path.splitext(lower_path)[1]
    if ext in (".json", ".yaml", ".yml"):
        return False
    return any(hint in lower_path for hint in SECURITY_CONTEXT_NAME_HINTS)

def build_global_security_context(project_path, project_report_dir, all_files):
    """Summarizes global auth/authz/middleware policies to reduce false positives during per-API analysis."""
    ctx_file = os.path.join(project_report_dir, "global_security_context.md")
    if os.path.exists(ctx_file):
        with open(ctx_file, "r", encoding="utf-8") as f:
            existing = f.read().strip()
        if existing and "not separately provided" not in existing:
            return existing

    sec_snippets = []
    for full_path in all_files:
        rel_path = os.path.relpath(full_path, project_path)
        if is_security_context_file(rel_path):
            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    snippet = f.read(4500).strip()
                if snippet:
                    sec_snippets.append(f"### File: {rel_path}\n```\n{snippet}\n```")
            except OSError:
                continue
        if len(sec_snippets) >= 5:
            break

    if not sec_snippets:
        summary = (
            "Global middleware/security configuration files were not separately provided (likely partial API-level code). "
            "Analyze conservatively based on the authentication, authorization, and input validation implemented inside each API handler."
        )
        with open(ctx_file, "w", encoding="utf-8") as f:
            f.write(summary + "\n")
        return summary

    print(f"[Phase 1A] Summarizing global security/middleware context (referencing {len(sec_snippets)} files)...", end=" ", flush=True)
    prompt = (
        "Below are excerpts from common/entrypoint and authentication/middleware files of a backend project.\n"
        "Summarize in 10 lines or fewer: (1) language/framework used, (2) global authentication/authorization mechanism (JWT, Session, Guard, permission check functions, etc.), "
        "and (3) database connection and global CORS/Rate-Limit/input validation policies.\n\n"
        + "\n\n".join(sec_snippets)[:12000]
    )
    try:
        summary = ask_ollama(prompt)
        print("Done")
    except Exception as e:
        print(f"Failed ({e})")
        summary = "Global security context summarization failed — analyze based on individual handler code."

    with open(ctx_file, "w", encoding="utf-8") as f:
        f.write(summary + "\n")
    return summary

def discover_apis():
    projects = sorted([d for d in os.listdir(TARGET_DIR) if os.path.isdir(os.path.join(TARGET_DIR, d))])
    if not projects:
        print(f"[Info] Please place the API project folder to analyze inside {TARGET_DIR} first.")
        sys.exit(0)

    print("\n=== Step 1: Select API Project to Analyze ===")
    for idx, name in enumerate(projects, 1):
        print(f"  {idx}. {name}")

    try:
        proj_idx = int(input("\nEnter project number: ").strip()) - 1
        selected_project = projects[proj_idx]
    except (ValueError, IndexError):
        print("[Error] Please enter a valid project number.")
        sys.exit(1)

    project_path = os.path.join(TARGET_DIR, selected_project)

    sub_dirs = sorted([
        d for d in os.listdir(project_path)
        if os.path.isdir(os.path.join(project_path, d)) and d not in IGNORE_DIRS and not d.startswith(".")
    ])

    print(f"\n=== Step 2: Select Analysis Scope within '{selected_project}' ===")
    print("  0. [Analyze Entire Project]")
    for idx, d in enumerate(sub_dirs, 1):
        print(f"  {idx}. {d}/")

    sub_input = input("\nEnter folder number(s) to analyze (comma-separated, e.g., 1,3 / 0 for all): ").strip()
    scan_paths = []
    scope_label = "all"

    if sub_input == "0" or sub_input == "":
        scan_paths.append(project_path)
    else:
        chosen_names = []
        for num in sub_input.split(","):
            num = num.strip()
            if not num.isdigit():
                continue
            idx = int(num) - 1
            if 0 <= idx < len(sub_dirs):
                folder_name = sub_dirs[idx]
                scan_paths.append(os.path.join(project_path, folder_name))
                chosen_names.append(folder_name)
        scope_label = "_".join(chosen_names) if chosen_names else "all"
        if not scan_paths:
            scan_paths.append(project_path)

    print("\n=== Step 3: Select API Discovery Mode ===")
    print("  1. Auto-filter API route/spec candidate files (recommended for full projects)")
    print("  2. Scan all source files in scope (for pre-parsed API files or custom frameworks)")
    mode = input("\nEnter mode number (default 1): ").strip() or "1"

    all_eligible = []
    skipped_large = 0
    for scan_root in scan_paths:
        for root, dirs, files in os.walk(scan_root):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for file in files:
                if file.endswith(TARGET_EXTS):
                    full_path = os.path.join(root, file)
                    file_size = os.path.getsize(full_path)
                    if 0 < file_size <= MAX_FILE_BYTES:
                        all_eligible.append(full_path)
                    elif file_size > MAX_FILE_BYTES:
                        skipped_large += 1

    if mode == "1":
        candidate_files = [p for p in all_eligible if is_api_candidate_file(p)]
        if not candidate_files and all_eligible:
            print("[Info] No API candidates detected by auto-filter; switching to full source file scan mode.")
            candidate_files = all_eligible
    else:
        candidate_files = all_eligible

    print(f"\n[*] Selected {len(candidate_files)} API target files out of {len(all_eligible)} eligible files (skipped oversized: {skipped_large})")
    if not candidate_files:
        sys.exit(0)

    confirm = input("Proceed with API inventory extraction -> per-API specification -> Docker sandbox verification? (y/n): ").strip().lower()
    if confirm != "y":
        print("Operation cancelled.")
        sys.exit(0)

    project_report_dir = os.path.join(REPORT_DIR, f"{selected_project}_{scope_label}")
    os.makedirs(project_report_dir, exist_ok=True)

    global_context = build_global_security_context(project_path, project_report_dir, all_eligible)

    inventory_path = os.path.join(project_report_dir, "api_inventory.json")
    inventory = {"project": selected_project, "project_path": project_path, "scanned_files": {}, "apis": []}
    if os.path.exists(inventory_path):
        try:
            with open(inventory_path, "r", encoding="utf-8") as f:
                inventory = json.load(f)
        except Exception:
            pass

    print(f"\n[Phase 1A] Starting per-file API endpoint extraction -> {inventory_path}\n")

    existing_keys = {
        (a.get("method"), a.get("path"), a.get("handler"), a.get("rel_path"))
        for a in inventory.get("apis", [])
    }

    for i, full_path in enumerate(candidate_files, 1):
        rel_path = os.path.relpath(full_path, project_path)
        if rel_path in inventory["scanned_files"]:
            print(f"[{i}/{len(candidate_files)}] Skipped (already extracted): {rel_path}")
            continue

        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
            code = f.read().strip()

        chunks = split_code_into_chunks(code, CHUNK_MAX_CHARS)
        start_time = time.time()
        chunk_note = f" (split into {len(chunks)} chunks)" if len(chunks) > 1 else ""
        print(f"[{i}/{len(candidate_files)}] Discovering APIs: {rel_path}{chunk_note} ...", end=" ", flush=True)

        file_found_count = 0
        chunk_failed = False

        for c_idx, chunk in enumerate(chunks, 1):
            extract_prompt = f"""Extract all externally exposed API endpoints (REST, GraphQL, gRPC, etc.) from the following source file (or API specification) section.
If there are no endpoints, return an empty array ([]). Never fabricate endpoints that do not exist in the code.
Respond strictly in the following JSON format only:
{{
  "apis": [
    {{
      "method": "GET|POST|PUT|DELETE|PATCH|GRAPHQL|GRPC|ANY",
      "path": "/api/v1/example/{{id}}",
      "handler": "function or method name",
      "summary": "One-line summary of the API functionality",
      "auth_hint": "Auth/permission decorator or middleware visible in code (or 'None' if absent)"
    }}
  ]
}}

[File Path]: {rel_path} (Chunk {c_idx}/{len(chunks)})
```
{chunk}
```
"""
            try:
                raw_resp = ask_ollama(extract_prompt, response_format="json")
                json_str = raw_resp[raw_resp.find("{"):raw_resp.rfind("}") + 1]
                parsed = json.loads(json_str)
                found_apis = parsed.get("apis", [])
                if not isinstance(found_apis, list):
                    found_apis = []

                for item in found_apis:
                    if not isinstance(item, dict):
                        continue
                    path_val = str(item.get("path", "")).strip()
                    handler_val = str(item.get("handler", "")).strip()
                    if not path_val and not handler_val:
                        continue
                    entry = {
                        "method": str(item.get("method", "ANY")).upper().strip(),
                        "path": path_val or f"/{handler_val}",
                        "handler": handler_val or "unknown",
                        "summary": str(item.get("summary", "")).strip(),
                        "auth_hint": str(item.get("auth_hint", "Unverified")).strip(),
                        "rel_path": rel_path,
                        "full_path": full_path,
                    }
                    dedup_key = (entry["method"], entry["path"], entry["handler"], entry["rel_path"])
                    if dedup_key not in existing_keys:
                        existing_keys.add(dedup_key)
                        inventory["apis"].append(entry)
                        file_found_count += 1
            except Exception as e:
                print(f"[Chunk {c_idx} failed: {e}]", end=" ", flush=True)
                chunk_failed = True
                continue

        if not chunk_failed or file_found_count > 0:
            inventory["scanned_files"][rel_path] = file_found_count
            with open(inventory_path, "w", encoding="utf-8") as jf:
                json.dump(inventory, jf, ensure_ascii=False, indent=2)

        elapsed = time.time() - start_time
        print(f"Found {file_found_count} ({elapsed:.1f}s)")

    unique_endpoints = {
        re.sub(r"<[^>]+>|\{[^}]+\}", "{param}", str(a.get("path", "")).split("?")[0].rstrip("/") or "/")
        for a in inventory["apis"]
    }
    print(f"\n[*] Phase 1A Complete:")
    print(f"    - Total identified APIs (Method+Path) : {len(inventory['apis'])}")
    print(f"    - Unique endpoints (Path)             : {len(unique_endpoints)}")
    return {
        "project": selected_project,
        "project_path": project_path,
        "project_report_dir": project_report_dir,
        "inventory_path": inventory_path,
        "global_context": global_context,
    }
