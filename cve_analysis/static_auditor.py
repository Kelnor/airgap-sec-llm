import os, sys, json, time
from config import TARGET_DIR, RESULT_DIR, TARGET_EXTS, IGNORE_DIRS, MAX_FILE_BYTES, ask_ollama

def run_static_audit():
    projects = sorted([d for d in os.listdir(TARGET_DIR) if os.path.isdir(os.path.join(TARGET_DIR, d))])
    if not projects:
        print(f"[Info] Please place the project folder to analyze inside {TARGET_DIR} first.")
        sys.exit(0)

    print("\n=== Step 1: Select Project to Analyze ===")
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

    target_files = []
    skipped_large = 0
    for scan_root in scan_paths:
        for root, dirs, files in os.walk(scan_root):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for file in files:
                if file.endswith(TARGET_EXTS):
                    full_path = os.path.join(root, file)
                    file_size = os.path.getsize(full_path)
                    if 0 < file_size <= MAX_FILE_BYTES:
                        target_files.append(full_path)
                    elif file_size > MAX_FILE_BYTES:
                        skipped_large += 1

    print(f"\n[*] Selected {len(target_files)} source code files. (Skipped oversized: {skipped_large})")
    if not target_files:
        sys.exit(0)

    confirm = input("Proceed with Stage 1 static analysis followed by automated Docker verification? (Control + C to stop) (y/n): ").strip().lower()
    if confirm != "y":
        print("Operation cancelled.")
        sys.exit(0)

    project_result_dir = os.path.join(RESULT_DIR, f"{selected_project}_{scope_label}")
    os.makedirs(project_result_dir, exist_ok=True)
    with open(os.path.join(project_result_dir, "audit_meta.json"), "w", encoding="utf-8") as mf:
        json.dump({"project": selected_project, "project_path": project_path, "scope": scope_label}, mf, ensure_ascii=False, indent=2)

    print(f"\n[Phase 1] Starting static source code deep analysis -> {project_result_dir}\n")

    for i, full_path in enumerate(target_files, 1):
        rel_path = os.path.relpath(full_path, project_path)
        safe_filename = rel_path.replace("/", "__") + ".md"
        out_file = os.path.join(project_result_dir, safe_filename)

        if os.path.exists(out_file):
            print(f"[{i}/{len(target_files)}] Skipped (already complete): {rel_path}")
            continue

        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
            code = f.read().strip()

        start_time = time.time()
        print(f"[{i}/{len(target_files)}] Analyzing: {rel_path} ...", end=" ", flush=True)

        prompt = (
            f"Project: {selected_project}\n"
            f"File Path: {rel_path}\n\n"
            f"```\n{code}\n```\n\n"
            "Always output `[VERDICT: VULNERABLE]` or `[VERDICT: SAFE]` on the very first line of your response.\n"
            "If there is no actually reproducible security vulnerability, output `[VERDICT: SAFE]` with a brief reason only.\n"
            "Only when a vulnerability clearly exists, analyze (1) Root Cause, (2) Data Flow, and (3) Secure Coding Remediation backed by specific code evidence. "
            "Never fabricate CVE numbers that are not present in the input."
        )

        try:
            answer_text = ask_ollama(prompt)
        except Exception as e:
            print(f"Failed ({e})")
            continue

        with open(out_file, "w", encoding="utf-8") as rf:
            rf.write(f"# In-Depth Vulnerability Analysis: `{rel_path}`\n\n{answer_text}\n")

        elapsed = time.time() - start_time
        print(f"Done ({elapsed:.1f}s)")

    return project_result_dir
