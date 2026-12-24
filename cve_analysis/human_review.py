#!/usr/bin/env python3
"""
Stage 3 Human-in-the-Loop (HITL) Manual Verification Tool for CVE Analysis
1) backfill: Injects the verification test code & reproduction commands from sandbox_runs/<case>/
             into existing verified_reports/*_VERIFIED.md files that were generated without them.
2) export  : Generates human_review_sheet.csv for manual Stage 3 verification.
3) apply   : Applies human_verdict (TP / FP / ERROR / INVALID), organizes verified_reports/ vs
             false_positive_reports/, and rebuilds dataset/verified_cve_train.jsonl with 2x-weighted
             human golden labels overriding AI auto-labels.
"""
import os
import re
import sys
import csv
import glob
import json
import random
import shutil
import argparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)
from config import (
    RESULT_DIR, SANDBOX_BASE, VERIFIED_REPORT_DIR, FP_REPORT_DIR,
    TP_RAW_DATASET, FP_DATASET, HUMAN_DATASET, HUMAN_REVIEW_CSV,
    VERIFIED_DATASET, PROCESSED_LOG
)
from docker_qa import _build_manual_verification_section, _resolve_project_path


def _load_dedup_jsonl(path):
    records = {}
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                key = obj.get("case_name") or line[:120]
                records[key] = obj
            except json.JSONDecodeError:
                continue
    return list(records.values())


def _inspect_sandbox_case(case_name):
    """Reads the generated test file and build/run metadata from sandbox_runs/<case_name>/."""
    work_dir = os.path.join(SANDBOX_BASE, case_name)
    if not os.path.isdir(work_dir):
        return None, "", "", "", work_dir, ""

    test_filename = None
    build_cmd = ""
    run_cmd = ""
    project_path = ""

    # 1) Prefer qa_meta.json if saved by docker_qa.py
    meta_path = os.path.join(work_dir, "qa_meta.json")
    if os.path.exists(meta_path):
        try:
            meta = json.load(open(meta_path, "r", encoding="utf-8"))
            test_filename = meta.get("test_filename") or None
            build_cmd = (meta.get("build_cmd") or "").strip()
            run_cmd = (meta.get("run_cmd") or "").strip()
            project_path = (meta.get("project_path") or "").strip()
        except Exception:
            pass

    if not project_path or not os.path.isdir(project_path):
        project_path = _resolve_project_path(case_name=case_name)

    # 2) Fallback: parse Dockerfile
    dockerfile_path = os.path.join(work_dir, "Dockerfile")
    if (not test_filename or not build_cmd) and os.path.exists(dockerfile_path):
        with open(dockerfile_path, "r", encoding="utf-8", errors="replace") as df:
            for line in df:
                line = line.strip()
                if not test_filename and line.startswith("COPY ") and "/app/" in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        test_filename = os.path.basename(parts[1])
                elif not build_cmd and line.startswith("RUN "):
                    build_cmd = line[4:].strip()

    if not test_filename:
        for entry in sorted(os.listdir(work_dir)):
            if entry not in ("Dockerfile", "qa_meta.json") and os.path.isfile(os.path.join(work_dir, entry)):
                test_filename = entry
                break

    test_code = ""
    if test_filename:
        test_path = os.path.join(work_dir, test_filename)
        if os.path.exists(test_path):
            with open(test_path, "r", encoding="utf-8", errors="replace") as tf:
                test_code = tf.read()

    # 3) Infer build_cmd / run_cmd if missing (e.g. legacy runs where Dockerfile had no RUN line)
    if test_filename:
        ext = os.path.splitext(test_filename)[1].lower()
        if not build_cmd and not any(c in run_cmd for c in ("clang", "gcc", "g++", "rustc")):
            if ext == ".c":
                build_cmd = f"clang -fsanitize=address,undefined -g {test_filename} -o test_bin"
            elif ext in (".cpp", ".cc", ".cxx"):
                build_cmd = f"clang++ -fsanitize=address,undefined -g {test_filename} -o test_bin"
            elif ext == ".rs":
                build_cmd = f"rustc {test_filename} -o test_bin"

        if not run_cmd:
            out_m = re.search(r"-o\s+(\S+)", build_cmd)
            if out_m:
                run_cmd = f"./{os.path.basename(out_m.group(1))}"
            elif ext == ".py":
                run_cmd = f"python3 {test_filename}"
            elif ext == ".sh":
                run_cmd = f"bash {test_filename}"
            elif ext in (".js", ".mjs"):
                run_cmd = f"node {test_filename}"
            else:
                run_cmd = "./test_bin"

    return test_filename, test_code, build_cmd, run_cmd, work_dir, project_path


def backfill_verified_reports(force=False):
    """Injects Stage 3 verification code into already-generated *_VERIFIED.md files from sandbox_runs/."""
    md_files = sorted(glob.glob(os.path.join(VERIFIED_REPORT_DIR, "*_VERIFIED.md")))
    if not md_files:
        print(f"[*] No *_VERIFIED.md reports found in {VERIFIED_REPORT_DIR}")
        return

    updated = 0
    skipped = 0
    missing = 0

    for md_path in md_files:
        with open(md_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()

        has_section = "## Manual Human Verification Guide & Test Code (Stage 3)" in content or "## 2. Manual Human Verification Guide & Test Code" in content
        if has_section and not force:
            skipped += 1
            continue

        case_name = os.path.basename(md_path)[:-len("_VERIFIED.md")]
        test_filename, test_code, build_cmd, run_cmd, work_dir, project_path = _inspect_sandbox_case(case_name)
        if not test_filename or not test_code.strip():
            print(f"  [!] Sandbox test code not found for: {case_name} ({work_dir})")
            missing += 1
            continue

        manual_guide = _build_manual_verification_section(
            case_name, test_filename, test_code, build_cmd, run_cmd, work_dir, project_path=project_path
        )
        section = f"## Manual Human Verification Guide & Test Code (Stage 3)\n{manual_guide}\n"

        if has_section:
            new_content = re.sub(
                r"##\s*(?:2\.\s*)?Manual Human Verification Guide & Test Code \(Stage 3\)\s*\n.*?(?=\n##\s*(?:2|3)\.\s*Docker Sandbox Reproduction Log|\Z)",
                lambda _: section.rstrip("\n"),
                content,
                count=1,
                flags=re.DOTALL,
            )
        else:
            marker = "## 2. Docker Sandbox Reproduction Log"
            if marker in content:
                new_content = content.replace(marker, section + "\n" + marker, 1)
            else:
                new_content = content.rstrip() + "\n\n" + section

        with open(md_path, "w", encoding="utf-8") as f:
            f.write(new_content)
        print(f"  [+] Backfilled verification code into: {os.path.basename(md_path)} (from {test_filename})")
        updated += 1

    print(f"\n[*] Backfill complete: updated {updated}, already present {skipped}, missing sandbox {missing}")


def export_review_csv(out_csv=HUMAN_REVIEW_CSV):
    processed = {}
    if os.path.exists(PROCESSED_LOG):
        try:
            with open(PROCESSED_LOG, "r", encoding="utf-8") as f:
                processed = json.load(f)
        except Exception:
            processed = {}

    # Preserve existing human entries
    prev_human = {}
    if os.path.exists(out_csv):
        with open(out_csv, "r", encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                cname = (row.get("case_name") or "").strip()
                if cname and (row.get("human_verdict") or "").strip():
                    prev_human[cname] = (
                        (row.get("human_verdict") or "").strip(),
                        (row.get("human_cwe") or "").strip(),
                        (row.get("human_reason") or "").strip(),
                    )

    cases = {}
    for md_path in sorted(glob.glob(os.path.join(VERIFIED_REPORT_DIR, "*_VERIFIED.md"))):
        cname = os.path.basename(md_path)[:-len("_VERIFIED.md")]
        cases[cname] = ("verified", md_path)

    for md_path in sorted(glob.glob(os.path.join(FP_REPORT_DIR, "*_FP.md"))):
        cname = os.path.basename(md_path)[:-len("_FP.md")]
        if cname not in cases:
            cases[cname] = ("false_positive", md_path)

    for cname, st in sorted(processed.items()):
        if cname not in cases and st in ("verified", "false_positive"):
            cases[cname] = (st, "")

    rows = []
    # Put Stage 2 verified cases first so reviewers prioritize them
    sorted_items = sorted(cases.items(), key=lambda kv: (0 if kv[1][0] == "verified" else 1, kv[0]))
    for idx, (cname, (st, rep_path)) in enumerate(sorted_items, 1):
        test_filename, _, _, _, work_dir, _ = _inspect_sandbox_case(cname)
        hv, hcwe, hreason = prev_human.get(cname, ("", "", ""))
        rows.append({
            "no": idx,
            "case_name": cname,
            "stage2_status": st,
            "test_filename": test_filename or "",
            "sandbox_dir": work_dir if os.path.isdir(work_dir) else "",
            "report_file": rep_path,
            "human_verdict": hv,
            "human_cwe": hcwe,
            "human_reason": hreason,
        })

    fieldnames = [
        "no", "case_name", "stage2_status", "test_filename",
        "sandbox_dir", "report_file", "human_verdict", "human_cwe", "human_reason"
    ]
    with open(out_csv, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"[*] Stage 3 CVE human review sheet generated: {out_csv} (total {len(rows)} cases)")
    print("    - Open each report_file (which includes the verification test code & commands) to verify against real source code.")
    print("    - Fill in human_verdict with TP / FP / ERROR / INVALID and human_reason with your verification notes.")
    print("    - Then run `python3 human_review.py apply` to organize reports and rebuild dataset/verified_cve_train.jsonl.")


def _find_original_report(case_name, report_file):
    if report_file and os.path.exists(report_file):
        return open(report_file, encoding="utf-8", errors="replace").read()[:3000]
    for md in glob.glob(os.path.join(RESULT_DIR, "*", f"{case_name}.md")):
        return open(md, encoding="utf-8", errors="replace").read()[:3000]
    return f"# Vulnerability Analysis: `{case_name}`"


def apply_human_reviews(in_csv=HUMAN_REVIEW_CSV, fp_ratio=1.5, human_weight=2, seed=42):
    if not os.path.exists(in_csv):
        print(f"[!] Review sheet not found: {in_csv}")
        print("    Run `python3 human_review.py export` first.")
        sys.exit(1)

    os.makedirs(VERIFIED_REPORT_DIR, exist_ok=True)
    os.makedirs(FP_REPORT_DIR, exist_ok=True)

    tp_cnt = fp_cnt = inv_cnt = skip_cnt = moved_to_fp = promoted_to_tp = 0
    human_records = []

    with open(in_csv, "r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            verdict = (row.get("human_verdict") or "").strip().upper()
            if not verdict:
                skip_cnt += 1
                continue

            case_name = (row.get("case_name") or "").strip()
            cwe = (row.get("human_cwe") or "").strip() or "CWE (Unspecified)"
            reason = (row.get("human_reason") or "").strip()
            rep_file = (row.get("report_file") or "").strip()

            verified_path = os.path.join(VERIFIED_REPORT_DIR, f"{case_name}_VERIFIED.md")
            fp_path = os.path.join(FP_REPORT_DIR, f"{case_name}_FP.md")

            spec_text = _find_original_report(case_name, rep_file)

            if verdict in ("INVALID", "ERROR"):
                inv_cnt += 1
                if os.path.exists(verified_path):
                    shutil.move(verified_path, os.path.join(FP_REPORT_DIR, f"{case_name}_{verdict}.md"))
                    moved_to_fp += 1
                human_records.append({
                    "case_name": case_name,
                    "label": "HUMAN_INVALID",
                    "messages": [],
                })
                continue

            if verdict == "TP":
                tp_cnt += 1
                if not os.path.exists(verified_path) and os.path.exists(fp_path):
                    shutil.move(fp_path, verified_path)
                    promoted_to_tp += 1
                reason_txt = reason or "Manual Stage 3 verification confirmed the vulnerability reproduces against the real source code."
                human_records.append({
                    "case_name": case_name,
                    "label": "HUMAN_TP",
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a security researcher who analyzes root causes of code security flaws and provides secure coding patches."
                        },
                        {
                            "role": "user",
                            "content": f"Review the following source code vulnerability analysis and determine whether a real vulnerability exists.\n\n{spec_text}"
                        },
                        {
                            "role": "assistant",
                            "content": (
                                f"[VERDICT: VULNERABLE]\n\n"
                                f"### CWE Classification\n{cwe}\n\n"
                                f"### Stage 3 Manual Verification Result (Confirmed TP)\n"
                                f"- Case: `{case_name}`\n"
                                f"- Verification Evidence: {reason_txt}"
                            )
                        }
                    ]
                })
            elif verdict == "FP":
                fp_cnt += 1
                if os.path.exists(verified_path):
                    shutil.move(verified_path, fp_path)
                    moved_to_fp += 1
                reason_txt = reason or "Manual Stage 3 verification confirmed the reported flaw is not reproducible in the actual codebase."
                human_records.append({
                    "case_name": case_name,
                    "label": "HUMAN_FP",
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a strict and objective security vulnerability researcher. Report [VERDICT: VULNERABLE] only when a reproducible security flaw exists; otherwise output [VERDICT: SAFE]."
                        },
                        {
                            "role": "user",
                            "content": f"Review the following source code vulnerability analysis and determine whether a real vulnerability exists.\n\n{spec_text}"
                        },
                        {
                            "role": "assistant",
                            "content": (
                                f"[VERDICT: SAFE]\n\n"
                                f"Manual Stage 3 verification confirmed that `{case_name}` is a false positive.\n\n"
                                f"### Safety Verification Evidence\n{reason_txt}"
                            )
                        }
                    ]
                })
            else:
                print(f"[!] Ignoring unknown verdict: {verdict} ({case_name})")
                skip_cnt += 1

    with open(HUMAN_DATASET, "w", encoding="utf-8") as out:
        for rec in human_records:
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # Rebuild balanced dataset -> VERIFIED_DATASET (used by fintuning_pipeline/train_and_deploy.sh cve)
    human_list = _load_dedup_jsonl(HUMAN_DATASET)
    override_keys = {r.get("case_name") for r in human_list if r.get("case_name")}
    human_valid = [r for r in human_list if r.get("label") in ("HUMAN_TP", "HUMAN_FP") and r.get("messages")]

    tp_list = [r for r in _load_dedup_jsonl(TP_RAW_DATASET) if r.get("case_name") not in override_keys]
    fp_list = [r for r in _load_dedup_jsonl(FP_DATASET) if r.get("case_name") not in override_keys]

    rng = random.Random(seed)
    rng.shuffle(tp_list)
    rng.shuffle(fp_list)

    if tp_list and fp_list:
        selected_fp = fp_list[:max(1, int(len(tp_list) * fp_ratio))]
    else:
        selected_fp = fp_list

    weighted_human = human_valid * max(1, int(human_weight))
    merged = tp_list + selected_fp + weighted_human
    rng.shuffle(merged)

    if merged:
        with open(VERIFIED_DATASET, "w", encoding="utf-8") as out:
            for rec in merged:
                out.write(json.dumps({"messages": rec["messages"]}, ensure_ascii=False) + "\n")

    print("\n" + "=" * 60)
    print("[Phase 3] CVE Human Review Applied & Dataset Rebuilt")
    print("=" * 60)
    print(f" - Confirmed TP (HUMAN_TP)         : {tp_cnt} (promoted +{promoted_to_tp})")
    print(f" - Confirmed FP (HUMAN_FP)         : {fp_cnt} (moved to false_positive_reports: {moved_to_fp})")
    print(f" - Excluded (INVALID / ERROR)      : {inv_cnt}")
    print(f" - Skipped (blank)                 : {skip_cnt}")
    print(f" - Final Training Dataset (x{human_weight} HITL): {VERIFIED_DATASET} (total {len(merged)} samples)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Stage 3 Human-in-the-Loop verification tool for CVE analysis")
    parser.add_argument(
        "action",
        choices=["backfill", "export", "apply"],
        help="backfill: inject sandbox test code into existing *_VERIFIED.md | export: create CSV | apply: apply human verdicts & rebuild dataset"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing Stage 3 verification section during backfill"
    )
    args = parser.parse_args()

    if args.action == "backfill":
        backfill_verified_reports(force=args.force)
    elif args.action == "export":
        export_review_csv()
    else:
        apply_human_reviews()
