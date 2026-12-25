import os, re, glob, json, subprocess
from config import (
    BASE_DIR, TARGET_DIR, SANDBOX_BASE, VERIFIED_REPORT_DIR, FP_REPORT_DIR,
    VERIFIED_DATASET, TP_RAW_DATASET, FP_DATASET, PROCESSED_LOG,
    VERDICT_VULN_TAG, VERDICT_SAFE_TAG, VULN_KEYWORDS, SAFE_KEYWORDS, ask_ollama
)

BASE_IMAGE_NAME = "sec-qa-base"
BASE_IMAGE_DIR = os.path.join(BASE_DIR, "base_image")
MAX_REPAIR_ATTEMPTS = 3

QA_CODE_SYSTEM_PROMPT = (
    "You are an expert security QA engineer writing minimal, compilable vulnerability verification harnesses "
    "for an isolated Linux Docker container (`sec-qa-base` with clang, gcc, AddressSanitizer, Python3, Rust). "
    "Never put prose explanations inside code blocks. Always include all required standard library headers "
    "and ensure the test compiles cleanly with zero missing headers or nonexistent .o files."
)

CRASH_SIGNATURES = (
    "ERROR: AddressSanitizer:",
    "SUMMARY: AddressSanitizer:",
    "ERROR: LeakSanitizer:",
    "SUMMARY: LeakSanitizer:",
    "UndefinedBehaviorSanitizer:",
    "runtime error:",
    "stack-buffer-overflow",
    "heap-buffer-overflow",
    "use-after-free",
    "double-free",
    "Segmentation fault",
    "AssertionError",
    "Assertion `",
    "VULN_CONFIRMED",
)

EXEC_ERROR_SIGNATURES = (
    "command not found",
    ": not found",
    "No such file or directory",
    "file not found",
    "fatal error:",
    "undefined reference",
    "linker command failed",
    "SyntaxError:",
    "IndentationError:",
    "ModuleNotFoundError:",
    "ImportError:",
    "Permission denied",
)

FAKE_RUN_CMD_PATTERNS = (
    "echo ",
    "printf ",
    "AddressSanitizer",
    "LeakSanitizer",
    "UndefinedBehaviorSanitizer",
    "Segmentation fault",
    "VULN_CONFIRMED",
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

def is_confirmed_crash(returncode, combined_out):
    """Confirms as True Positive only on genuine runtime crashes, sanitizer hits, or explicit reproduction signatures, excluding compile/env errors."""
    if returncode in (126, 127):
        return False
    if any(err in combined_out for err in EXEC_ERROR_SIGNATURES):
        return False
    if any(sig in combined_out for sig in CRASH_SIGNATURES):
        return True
    # Signal-based crashes (e.g., 134 SIGABRT, 139 SIGSEGV, 136 SIGFPE)
    if returncode < 0 or returncode >= 128:
        return True
    return False

def _detect_code_fence_lang(filename):
    ext = os.path.splitext(filename or "")[1].lower()
    return {
        ".c": "c",
        ".h": "c",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".cxx": "cpp",
        ".py": "python",
        ".rs": "rust",
        ".go": "go",
        ".java": "java",
        ".js": "javascript",
        ".ts": "typescript",
        ".php": "php",
        ".rb": "ruby",
        ".sh": "bash",
    }.get(ext, "")

def _resolve_project_path(target_result_dir=None, case_name=""):
    """Resolves the original target project directory under raw_reports/ for mounting into the sandbox."""
    if target_result_dir:
        meta_file = os.path.join(target_result_dir, "audit_meta.json")
        if os.path.exists(meta_file):
            try:
                p = json.load(open(meta_file, "r", encoding="utf-8")).get("project_path", "")
                if p and os.path.isdir(p):
                    return p
            except Exception:
                pass

    rel_candidate = case_name.replace("__", os.sep) if case_name else ""
    if os.path.isdir(TARGET_DIR):
        for entry in sorted(os.listdir(TARGET_DIR)):
            cand_dir = os.path.join(TARGET_DIR, entry)
            if not os.path.isdir(cand_dir):
                continue
            if rel_candidate and os.path.exists(os.path.join(cand_dir, rel_candidate)):
                return cand_dir
            if target_result_dir and os.path.basename(target_result_dir).startswith(entry + "_"):
                return cand_dir
    return ""

def _load_target_source_snippet(project_path, case_name, max_chars=4500):
    """Loads the actual target source file from raw_reports/ so the LLM uses real logic instead of guessing headers."""
    if not project_path or not case_name:
        return ""
    rel_path = case_name.replace("__", os.sep)
    full_path = os.path.join(project_path, rel_path)
    if not os.path.isfile(full_path):
        return ""
    try:
        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(max_chars).strip()
    except OSError:
        return ""

def _collect_include_flags(project_path, case_name="", test_code=""):
    """Builds concise -I/project/... flags for the target file's directory, common include dirs, and headers referenced in test_code."""
    if not project_path or not os.path.isdir(project_path):
        return ""
    inc_dirs = []
    seen = set()

    def _add(rel_dir):
        norm = rel_dir.replace("\\", "/").strip("/")
        path_in_container = f"/project/{norm}" if norm else "/project"
        if path_in_container not in seen:
            seen.add(path_in_container)
            inc_dirs.append(path_in_container)

    # 1) Target file's own directory first (e.g., src/cleanup)
    if case_name:
        rel_dir = os.path.dirname(case_name.replace("__", "/"))
        if rel_dir and os.path.isdir(os.path.join(project_path, rel_dir)):
            _add(rel_dir)

    # 2) Common include/shared library directories + project root
    for common in ("include", "inc", "src/include", "src/util", "src/global"):
        if os.path.isdir(os.path.join(project_path, common)):
            _add(common)
    _add("")

    # 3) Only add extra directories if they contain a header explicitly #included in test_code
    needed_headers = set(re.findall(r'#include\s+"([^"]+)"', test_code or ""))
    if needed_headers:
        for root, dirs, files in os.walk(project_path):
            dirs[:] = [d for d in sorted(dirs) if d not in (".git", "build", "dist", "node_modules")]
            for h in list(needed_headers):
                if os.path.basename(h) in files:
                    _add(os.path.relpath(root, project_path))
                    needed_headers.discard(h)
            if not needed_headers:
                break

    return " ".join(f"-I{d}" for d in inc_dirs)

def _append_include_flags(build_cmd, include_flags):
    """Appends project -I/project/... include flags to C/C++ compiler commands if not already present."""
    if not build_cmd or not include_flags:
        return build_cmd
    if "-I/project" in build_cmd:
        return build_cmd
    if any(cc in build_cmd for cc in ("clang", "gcc", "g++", "cc ")):
        return f"{build_cmd} {include_flags}"
    return build_cmd

def _sanitize_build_and_run_cmds(safe_test_filename, build_cmd, run_cmd):
    """Normalizes build/run commands, stripping nonexistent .o files and enforcing compilation for compiled languages."""
    ext = os.path.splitext(safe_test_filename)[1].lower()
    build_cmd = (build_cmd or "").strip().strip("`")
    run_cmd = (run_cmd or "").strip().strip("`")

    # Reject or strip references to nonexistent prebuilt .o object files or wrong /project/test_vuln.c paths
    if build_cmd:
        tokens = [t for t in build_cmd.split() if not t.endswith(".o")]
        tokens = [safe_test_filename if t == f"/project/{safe_test_filename}" else t for t in tokens]
        build_cmd = " ".join(tokens)

    if ext == ".c":
        if not build_cmd or safe_test_filename not in build_cmd:
            build_cmd = f"clang -fsanitize=address,undefined -g {safe_test_filename} -o test_bin"
        if not run_cmd or any(pat in run_cmd for pat in FAKE_RUN_CMD_PATTERNS):
            out_m = re.search(r"-o\s+(\S+)", build_cmd)
            run_cmd = f"./{os.path.basename(out_m.group(1))}" if out_m else "./test_bin"
    elif ext in (".cpp", ".cc", ".cxx"):
        if not build_cmd or safe_test_filename not in build_cmd:
            build_cmd = f"clang++ -fsanitize=address,undefined -g {safe_test_filename} -o test_bin"
        if not run_cmd or any(pat in run_cmd for pat in FAKE_RUN_CMD_PATTERNS):
            out_m = re.search(r"-o\s+(\S+)", build_cmd)
            run_cmd = f"./{os.path.basename(out_m.group(1))}" if out_m else "./test_bin"
    elif ext == ".rs":
        if not build_cmd or safe_test_filename not in build_cmd:
            build_cmd = f"rustc {safe_test_filename} -o test_bin"
        if not run_cmd or any(pat in run_cmd for pat in FAKE_RUN_CMD_PATTERNS):
            run_cmd = "./test_bin"
    elif ext == ".py":
        build_cmd = ""
        if not run_cmd or any(pat in run_cmd for pat in FAKE_RUN_CMD_PATTERNS):
            run_cmd = f"python3 {safe_test_filename}"
    elif not run_cmd:
        run_cmd = f"./{safe_test_filename}"

    if any(pat in run_cmd for pat in FAKE_RUN_CMD_PATTERNS):
        raise ValueError(f"Rejected suspicious run_cmd containing fake output: {run_cmd}")

    return build_cmd, run_cmd

def _extract_code_block(text):
    """Extracts code from a markdown code fence, stripping fences cleanly even if closing backticks are omitted."""
    if not text:
        return ""
    m = re.search(r"```(?:[a-zA-Z0-9_+-]+)?\s*\n(.*?)```", text, re.DOTALL)
    if m:
        return m.group(1).strip() + "\n"
    cleaned = re.sub(r"^\s*```[a-zA-Z0-9_+-]*\s*\n?", "", text.strip())
    cleaned = re.sub(r"\n?\s*```\s*$", "", cleaned)
    return cleaned.strip() + "\n"

def _parse_cve_qa_spec(raw_resp, default_ext=".c"):
    """Parses section-delimited responses (more reliable than JSON for 7B models embedding C/C++ code)."""
    sections = {}
    pattern = re.compile(
        r"===\s*(TEST_FILENAME|BUILD_CMD|RUN_CMD|ROOT_CAUSE|SECURE_PATCH|TEST_CODE)\s*===",
        re.IGNORECASE
    )
    matches = list(pattern.finditer(raw_resp or ""))
    for i, m in enumerate(matches):
        key = m.group(1).upper()
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(raw_resp)
        sections[key] = raw_resp[start:end].strip()

    test_code = _extract_code_block(sections.get("TEST_CODE", ""))
    if not test_code.strip():
        m_any = re.search(r"```(?:c|cpp|python3?|py|rust|sh)?\s*\n(.*?)```", raw_resp or "", re.DOTALL | re.IGNORECASE)
        if m_any:
            test_code = m_any.group(1).strip() + "\n"
    if not test_code.strip():
        raise ValueError("Could not find an executable TEST_CODE block in the response.")

    raw_fname = (sections.get("TEST_FILENAME", "").splitlines() or [f"test_vuln{default_ext}"])[0].strip().strip("`\"'")
    safe_test_filename = os.path.basename(raw_fname) or f"test_vuln{default_ext}"
    if safe_test_filename in (".", ".."):
        safe_test_filename = f"test_vuln{default_ext}"

    build_cmd = (sections.get("BUILD_CMD", "").splitlines() or [""])[0].strip()
    if build_cmd.lower() in ("none", "n/a", '""', "''"):
        build_cmd = ""
    run_cmd = (sections.get("RUN_CMD", "").splitlines() or [""])[0].strip()

    root_cause = sections.get("ROOT_CAUSE", "").strip() or "Memory/security defect (see Stage 1 analysis)"
    secure_patch = _extract_code_block(sections.get("SECURE_PATCH", "")) if "```" in sections.get("SECURE_PATCH", "") else sections.get("SECURE_PATCH", "").strip()

    return {
        "test_filename": safe_test_filename,
        "test_code": test_code,
        "build_cmd": build_cmd,
        "run_cmd": run_cmd,
        "root_cause_summary": root_cause,
        "secure_patch": secure_patch or "(See Stage 1 analysis)",
    }

def _build_compile_error_hint(err_log):
    """Generates targeted compiler fix hints from clang/gcc error output for the auto-repair loop."""
    hints = []
    if "file not found" in err_log or "No such file or directory" in err_log:
        hints.append(
            "- A `#include \"...\"` header does not exist or has heavy unbuilt project dependencies. "
            "REMOVE that `#include \"...\"` line and instead define minimal structs/macros/helper stubs inline using standard C headers only."
        )
    if "too many errors emitted" in err_log:
        hints.append(
            "- Including internal project headers pulled in complex build-system dependencies. "
            "Remove all `#include \"...\"` project headers and make the test 100% self-contained using ONLY standard C headers (`<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<stdint.h>`, `<unistd.h>`, `<limits.h>`, etc.) with the target vulnerable function logic inlined."
        )
    if "undefined reference to `main'" in err_log or "undefined reference to 'main'" in err_log:
        hints.append("- Add an `int main(void)` entrypoint that invokes the test case.")
    if "undefined reference to" in err_log:
        hints.append("- A referenced project symbol is not linked (no .o/.a libraries exist). Inline the minimal target function and stub any external helper functions directly inside the test file.")
    if any(fn in err_log for fn in ("strchr", "memset", "memcpy", "strcmp", "strlen", "strdup")):
        hints.append("- Add `#include <string.h>` at the top of the file.")
    if any(fn in err_log for fn in ("exit", "EXIT_FAILURE", "malloc", "calloc", "free")):
        hints.append("- Add `#include <stdlib.h>` at the top of the file.")
    if any(fn in err_log for fn in ("sleep", "read", "write", "close", "fork", "uid_t", "gid_t", "ssize_t")):
        hints.append("- Add `#include <unistd.h>` and `#include <sys/types.h>` at the top of the file.")
    if "wait(" in err_log or "waitpid" in err_log:
        hints.append("- Add `#include <sys/wait.h>` at the top of the file.")
    if "umask" in err_log or "mkdir" in err_log or "stat" in err_log:
        hints.append("- Add `#include <sys/stat.h>` at the top of the file.")
    if "CHAR_BIT" in err_log or "INT_MAX" in err_log or "PATH_MAX" in err_log:
        hints.append("- Add `#include <limits.h>` at the top of the file.")
    if "time_t" in err_log:
        hints.append("- Add `#include <time.h>` at the top of the file.")
    return "\n".join(hints) if hints else "- Fix the exact compiler errors shown above and keep the file completely self-contained with all required standard headers."

def _build_manual_verification_section(case_name, test_filename, test_code, build_cmd, run_cmd, work_dir, project_path=""):
    """Generates a Stage 3 manual verification guide containing the exact test code and reproduction commands."""
    lang = _detect_code_fence_lang(test_filename)
    include_flags = _collect_include_flags(project_path, case_name, test_code=test_code)
    effective_build = _append_include_flags(build_cmd, include_flags)
    combined_cmd = f"{effective_build} && {run_cmd}" if effective_build else run_cmd
    src_mount = f' -v "{project_path}:/project:ro"' if project_path else ""
    src_note = f"\n- **Original Source Mounted (Read-Only)**: `{project_path}` -> `/project`" if project_path else ""

    return f"""- **Test File**: `{test_filename}`
- **Sandbox Directory**: `{work_dir}`{src_note}
- **Build Command**: `{effective_build or "(none - interpreted script)"}`
- **Run Command**: `{run_cmd}`

#### (1) Verification Test Code (`{test_filename}`)
```{lang}
{test_code.strip()}
```

#### (2) Reproduce in Isolated Docker Container (`sec-qa-base` — macOS / Linux / WSL2)
```bash
docker run --rm --network none -v "{work_dir}:/work"{src_mount} -w /work {BASE_IMAGE_NAME} /bin/sh -c '{combined_cmd}'
```

#### (3) Stage 3 Human Verification Criteria
- **Confirmed True Positive (`TP`)**: The test accurately reflects the actual target source code (without omitting existing bounds/auth/null checks), reproduces a genuine sanitizer/runtime defect, and applying the proposed patch eliminates the failure.
- **Confirmed False Positive (`FP`)**: The test relies on unreachable preconditions, omits existing guards from the real codebase, or triggers a synthetic bug introduced only in the mock test code.
- **Verification Error (`ERROR`)**: The test failed to build/link due to missing project dependencies or environment setup rather than proving the code is safe."""

def ensure_base_image(image_name=BASE_IMAGE_NAME, base_dir=BASE_IMAGE_DIR):
    """Automatically builds the local base image from base_image/Dockerfile if missing."""
    inspect = subprocess.run(
        ["docker", "image", "inspect", image_name],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if inspect.returncode == 0:
        return True

    dockerfile_path = os.path.join(base_dir, "Dockerfile")
    if not os.path.exists(dockerfile_path):
        print(f"[!] Base image '{image_name}' is missing and Dockerfile not found: {dockerfile_path}")
        return False

    print(f"[*] Base image '{image_name}' not found locally; starting automatic build... ({base_dir})")
    print("[*] This runs only once and may take a few minutes to install packages.")
    build = subprocess.run(["docker", "build", "-t", image_name, base_dir])
    if build.returncode != 0:
        print(f"[!] Failed to build base image '{image_name}'. Please check network connectivity and Docker status.")
        return False

    print(f"[*] Base image '{image_name}' build complete!\n")
    return True

def run_docker_qa_pipeline(target_result_dir):
    print("\n" + "=" * 60)
    print("[Phase 2] Selecting Suspected Vulnerability Reports & Starting Docker Sandbox QA")
    print("=" * 60)

    docker_check = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if docker_check.returncode != 0:
        print("[!] Docker is not running. Please start Docker Desktop (or OrbStack/Colima) and try again.")
        return

    if not ensure_base_image():
        return

    candidates = []
    for md_file in sorted(glob.glob(f"{target_result_dir}/*.md")):
        with open(md_file, "r", encoding="utf-8") as f:
            text = f.read()
        if is_candidate_report(text):
            candidates.append((md_file, text))

    print(f"[*] Selected {len(candidates)} suspected vulnerability reports from analysis results.\n")
    if not candidates:
        print("[*] No suspected vulnerability items to verify; exiting pipeline.")
        return

    processed = _load_processed()
    confirmed_count = 0
    fp_count = 0
    err_count = 0

    for idx, (md_path, report_text) in enumerate(candidates, 1):
        case_name = os.path.splitext(os.path.basename(md_path))[0]
        verified_md_path = os.path.join(VERIFIED_REPORT_DIR, f"{case_name}_VERIFIED.md")

        if os.path.exists(verified_md_path) or case_name in processed:
            prev_status = processed.get(case_name, "verified")
            print(f"[{idx}/{len(candidates)}] Skipped (already processed: {prev_status}): {case_name}")
            continue

        work_dir = os.path.join(SANDBOX_BASE, case_name)
        os.makedirs(work_dir, exist_ok=True)
        project_path = _resolve_project_path(target_result_dir, case_name)
        rel_target_file = case_name.replace("__", "/")
        default_ext = os.path.splitext(rel_target_file)[1].lower() or ".c"
        if default_ext not in (".c", ".cpp", ".cc", ".py", ".rs", ".js", ".go", ".sh"):
            default_ext = ".c"

        source_snippet = _load_target_source_snippet(project_path, case_name, max_chars=4000)
        source_section = (
            f"\n[Original Target Source Excerpt (`{rel_target_file}`)]\n```\n{source_snippet}\n```\n"
            if source_snippet else ""
        )

        print(f"[{idx}/{len(candidates)}] Running isolated verification: {case_name}")

        gen_prompt = f"""Based on the security analysis report and original source excerpt below, write a minimal, **compilable** verification harness
to reproduce and test the suspected defect (buffer overflow, use-after-free, memory leak, boundary error, etc.) with AddressSanitizer/UBSan or a unit test.

[Mandatory Rules]
1. The original source tree is mounted read-only at `/project` (unbuilt — there are NO `.o` or `.a` object files).
2. NEVER invent nonexistent header filenames (like `#include "command.h"`) and NEVER reference `.o` files in `build_cmd`.
3. Because large C/C++ projects have complex internal headers, prefer writing a **100% self-contained test file** using ONLY standard library headers (`<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<stdint.h>`, `<unistd.h>`, `<limits.h>`, `<sys/stat.h>`, `<sys/wait.h>`, etc.) that faithfully reproduces the exact vulnerable function logic from the original source with minimal struct/helper stubs and an `int main(void)` entrypoint.
4. NEVER use `echo` or `printf` in `run_cmd` to fake sanitizer or crash messages — `run_cmd` must only run the compiled binary or script (e.g., `./test_bin` or `python3 test_vuln.py`).
5. Do NOT use JSON. Output strictly using the 6 section delimiters below:

===TEST_FILENAME===
test_vuln{default_ext}
===BUILD_CMD===
clang -fsanitize=address,undefined -g test_vuln.c -o test_bin
===RUN_CMD===
./test_bin
===ROOT_CAUSE===
<1-2 sentences describing the exact defect in the target code>
===SECURE_PATCH===
```
<concise secure coding fix>
```
===TEST_CODE===
```
<complete, self-contained compilable test program with int main(void)>
```

[Analysis Report]
{report_text[:3500]}
{source_section}
"""
        try:
            raw_resp = ask_ollama(gen_prompt, system=QA_CODE_SYSTEM_PROMPT)
            spec = _parse_cve_qa_spec(raw_resp, default_ext=default_ext)
            safe_test_filename = spec["test_filename"]
            build_cmd, run_cmd = _sanitize_build_and_run_cmds(
                safe_test_filename, spec["build_cmd"], spec["run_cmd"]
            )
            test_code = spec["test_code"]
        except Exception as e:
            print(f"  -> [Skipped] Failed to generate test spec: {e}")
            processed[case_name] = "spec_error"
            err_count += 1
            _save_processed(processed)
            continue

        docker_base_cmd = [
            "docker", "run", "--rm", "--network", "none", "--memory=2g", "--cpus=1",
            "-v", f"{work_dir}:/work",
        ]
        if project_path:
            docker_base_cmd += ["-v", f"{project_path}:/project:ro"]
        docker_base_cmd += ["-w", "/work", BASE_IMAGE_NAME, "/bin/sh", "-c"]

        try:
            build_succeeded = True
            effective_build_cmd = build_cmd

            # Step 1: Isolated compile/build with up to MAX_REPAIR_ATTEMPTS automatic compiler-error repairs
            for attempt in range(MAX_REPAIR_ATTEMPTS + 1):
                include_flags = _collect_include_flags(project_path, case_name, test_code=test_code)
                effective_build_cmd = _append_include_flags(build_cmd, include_flags) if build_cmd else ""

                with open(os.path.join(work_dir, safe_test_filename), "w", encoding="utf-8") as tf:
                    tf.write(test_code)

                with open(os.path.join(work_dir, "qa_meta.json"), "w", encoding="utf-8") as mf:
                    json.dump({
                        "test_filename": safe_test_filename,
                        "build_cmd": effective_build_cmd,
                        "run_cmd": run_cmd,
                        "project_path": project_path,
                    }, mf, ensure_ascii=False, indent=2)

                if not effective_build_cmd:
                    build_succeeded = True
                    break

                build_proc = subprocess.run(
                    docker_base_cmd + [effective_build_cmd],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60
                )
                if build_proc.returncode == 0:
                    build_succeeded = True
                    break

                build_err_log = (build_proc.stderr or build_proc.stdout or "").strip()
                err_tail = " | ".join(build_err_log.splitlines()[-3:])
                if attempt < MAX_REPAIR_ATTEMPTS:
                    hints = _build_compile_error_hint(build_err_log)
                    print(f"  -> [Compile Failed -> Auto-repair retry {attempt + 1}/{MAX_REPAIR_ATTEMPTS}] {err_tail[:140]}")
                    repair_prompt = f"""The verification test `{safe_test_filename}` failed to compile in Docker (`{effective_build_cmd}`).
Fix all compiler/linker errors and return ONLY the complete fixed source code inside a single markdown code block.

[Mandatory Fix Instructions]
{hints}
- Do NOT include nonexistent project headers or rely on `.o` files.
- Keep the exact vulnerable logic from the original target code intact while using minimal inline structs/stubs and standard library headers.

[Compiler Error Log]
```
{build_err_log[-1800:]}
```

[Previous Code]
```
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

                print(f"  -> [Compile/Build Failed] Reason: {err_tail}")
                with open(os.path.join(work_dir, "compile_error.log"), "w", encoding="utf-8") as ef:
                    ef.write(build_err_log + "\n")
                build_succeeded = False
                processed[case_name] = "compile_error"
                err_count += 1
                break

            if not build_succeeded:
                continue

            # Step 2: Isolated execution of compiled binary/script
            proc = subprocess.run(
                docker_base_cmd + [run_cmd],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
            )

            combined_out = (proc.stdout + "\n" + proc.stderr).strip()
            with open(os.path.join(work_dir, "qa_run.log"), "w", encoding="utf-8") as lf:
                lf.write(f"exit_code={proc.returncode}\nrun_cmd={run_cmd}\n---\n{combined_out}\n")

            manual_guide = _build_manual_verification_section(
                case_name, safe_test_filename, test_code, effective_build_cmd, run_cmd, work_dir, project_path=project_path
            )

            if is_confirmed_crash(proc.returncode, combined_out):
                confirmed_count += 1
                print(f"  -> [True Positive Confirmed!] Flaw reproduced (exit={proc.returncode}). Saving to verified report and training dataset.")

                final_report = f"""# [Verified TP] In-Depth Vulnerability Analysis & Patch Report: `{case_name}`

- **Final Verdict**: `[VERDICT: VULNERABLE]` (Stage 2 Docker Sandbox TP — Pending Stage 3 Human Review)
- **Exit Code**: `{proc.returncode}`

## 1. Root Cause
{spec['root_cause_summary']}

## 2. Manual Human Verification Guide & Test Code (Stage 3)
{manual_guide}

## 3. Docker Sandbox Reproduction Log
```text
{combined_out[:2000]}
```

## 4. Secure Coding Patch Code
```
{spec['secure_patch']}
```

---
## 5. Original Stage 1 Analysis
{report_text}
"""
                with open(verified_md_path, "w", encoding="utf-8") as vf:
                    vf.write(final_report)

                train_record = {
                    "case_name": case_name,
                    "label": "TP",
                    "messages": [
                        {"role": "system", "content": "You are a security researcher who analyzes root causes of code security flaws and provides secure coding patches."},
                        {"role": "user", "content": f"Explain the root cause, trigger mechanism, and remediation patch for the security flaw in the following code.\n\n{report_text[:3000]}"},
                        {"role": "assistant", "content": f"[VERDICT: VULNERABLE]\n\n### Root Cause\n{spec['root_cause_summary']}\n\n### Verification Log Summary\n{combined_out[:800]}\n\n### Secure Coding Patch\n```\n{spec['secure_patch']}\n```"}
                    ]
                }
                with open(TP_RAW_DATASET, "a", encoding="utf-8") as jf:
                    jf.write(json.dumps(train_record, ensure_ascii=False) + "\n")
                with open(VERIFIED_DATASET, "a", encoding="utf-8") as jf:
                    jf.write(json.dumps({"messages": train_record["messages"]}, ensure_ascii=False) + "\n")

                processed[case_name] = "verified"
            else:
                fp_count += 1
                print(f"  -> [False Positive Excluded] Flaw was not reproduced in sandbox test (exit={proc.returncode}).")
                fp_md_path = os.path.join(FP_REPORT_DIR, f"{case_name}_FP.md")
                fp_report = f"""# [False Positive Dismissed] Vulnerability Sandbox Verification Report: `{case_name}`

- **Final Verdict**: `[VERDICT: SAFE]` (Dismissed as FP in Docker Sandbox)
- **Exit Code**: `{proc.returncode}`

## 1. Reason for Dismissal
Executing the verification test inside the isolated Docker environment did not reproduce a sanitizer hit, crash, or explicit vulnerability confirmation.

## 2. Manual Human Verification Guide & Test Code (Stage 3)
{manual_guide}

## 3. Docker Sandbox Verification Log
```text
{combined_out[:2000]}
```

---
## 4. Original Stage 1 Analysis
{report_text}
"""
                with open(fp_md_path, "w", encoding="utf-8") as fpf:
                    fpf.write(fp_report)

                fp_record = {
                    "case_name": case_name,
                    "label": "FP_CORRECTION",
                    "messages": [
                        {"role": "system", "content": "You are a strict and objective security vulnerability researcher. Report [VERDICT: VULNERABLE] only when a reproducible security flaw exists; otherwise output [VERDICT: SAFE]."},
                        {"role": "user", "content": f"Review the following source code security analysis and determine whether a real vulnerability exists.\n\n{report_text[:3000]}"},
                        {"role": "assistant", "content": f"[VERDICT: SAFE]\n\nIsolated Docker verification did not reproduce the suspected defect. This finding is dismissed as a false positive.\n\n### Verification Log Summary\n{combined_out[:500]}"}
                    ]
                }
                with open(FP_DATASET, "a", encoding="utf-8") as jf:
                    jf.write(json.dumps(fp_record, ensure_ascii=False) + "\n")

                processed[case_name] = "false_positive"

        except subprocess.TimeoutExpired:
            print("  -> [Timeout] Container build or execution timed out.")
            processed[case_name] = "timeout"
            err_count += 1
        except Exception as e:
            print(f"  -> [Error] Exception during Docker execution: {e}")
            processed[case_name] = "runtime_error"
            err_count += 1
        finally:
            _save_processed(processed)

    print(f"\n[Phase 2 Complete]")
    print(f" - Stage 2 Confirmed True Positives: {confirmed_count}")
    print(f" - Stage 2 Dismissed False Positives: {fp_count}")
    print(f" - Compile/Spec/Runtime Errors     : {err_count}")
    print(f" - Verified Reports Directory      : {VERIFIED_REPORT_DIR}")
    print(f" - False Positive Reports Directory: {FP_REPORT_DIR}")
    print(f" - Training Dataset                : {VERIFIED_DATASET}")
    print(f"\n[*] Next steps (Stage 3 Human Verification):")
    print(f"    1. Review the test code inside {VERIFIED_REPORT_DIR}/*_VERIFIED.md")
    print(f"    2. Run `python3 human_review.py export` -> fill in `human_review_sheet.csv` -> run `python3 human_review.py apply`")
