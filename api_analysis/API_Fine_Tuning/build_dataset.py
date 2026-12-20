import os
import re
import sys
import csv
import glob
import json
import random
import shutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import (
    REPORT_DIR, VERIFIED_REPORT_DIR, FP_REPORT_DIR,
    TP_DATASET, FP_DATASET, QA_CODE_DATASET, HUMAN_DATASET,
    HUMAN_REVIEW_CSV, MERGED_DATASET, ask_ollama
)

PATCH_GENERATED_MARKER = "<!-- PATCH_GENERATED -->"
PATCH_PENDING_MARKER = "<!-- PATCH_PENDING -->"

PATCH_SYSTEM_PROMPT = (
    "You are an enterprise backend API secure coding patch expert. "
    "Based on a confirmed vulnerable API analysis report, write concrete, production-ready "
    "secure coding patch code and a concise summary of the key changes."
)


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


def _find_latest_report_dir():
    dirs = [d for d in sorted(glob.glob(os.path.join(REPORT_DIR, "*"))) if os.path.isdir(d)]
    return dirs[-1] if dirs else REPORT_DIR


def _has_generated_patch(md_text):
    """Checks whether secure patch code has already been generated and saved in the report."""
    if PATCH_GENERATED_MARKER in md_text:
        return True
    if PATCH_PENDING_MARKER in md_text:
        return False
    m = re.search(r"##\s*4\.\s*Secure Coding Patch Code\s*\n(.*?)(?:\n---|\n##\s*\d+\.|\Z)", md_text, re.DOTALL)
    if not m:
        return False
    body = m.group(1).strip()
    if not body or "patch omitted" in body.lower() or "automatically generated" in body.lower():
        return False
    return "```" in body


def _generate_patch_for_report(case_name, md_text, owasp="", human_reason=""):
    """Calls the LLM to generate secure coding patch code only for reports confirmed as TP in Stage 3 human review."""
    extra_ctx = []
    if owasp:
        extra_ctx.append(f"- Confirmed OWASP Category: {owasp}")
    if human_reason:
        extra_ctx.append(f"- Stage 3 Human Verification Evidence: {human_reason}")
    extra_block = "\n".join(extra_ctx) if extra_ctx else "- Stage 3 Human Verification Result: TP (Confirmed Vulnerability)"

    prompt = f"""Below is an API vulnerability report confirmed as a True Positive (TP) via Stage 3 manual human verification.
Write **secure coding patch code** that fundamentally fixes this vulnerability.

[Confirmed Verification Info]
- Case: `{case_name}`
{extra_block}

[Guidelines]
1. Include an executable/applicable code block fenced with the appropriate target language (e.g., ```python ... ```).
2. Clearly present the core remediation logic that eliminates the flaw (e.g., authentication/authorization checks, ownership/admin role verification, input validation, parameterized queries).
3. Below the patch code, add 2-4 bullet points summarizing the key changes.

[Vulnerability Analysis Report]
{md_text[:5500]}
"""
    return ask_ollama(prompt, system=PATCH_SYSTEM_PROMPT).strip()


def _upsert_patch_section(md_text, patch_content):
    """Updates or inserts the `## 4. Secure Coding Patch Code` section in the report Markdown."""
    new_section = (
        f"## 4. Secure Coding Patch Code\n"
        f"{PATCH_GENERATED_MARKER}\n"
        f"{patch_content.strip()}\n"
    )
    pattern = re.compile(
        r"##\s*4\.\s*Secure Coding Patch Code\s*\n.*?(?=\n---|\n##\s*5\.|\Z)",
        re.DOTALL
    )
    if pattern.search(md_text):
        return pattern.sub(lambda _: new_section.rstrip("\n"), md_text, count=1)

    sep_idx = md_text.find("\n---\n")
    if sep_idx != -1:
        return md_text[:sep_idx] + "\n\n" + new_section + md_text[sep_idx:]
    return md_text.rstrip() + "\n\n" + new_section


def sync_human_review_and_patches(in_csv=HUMAN_REVIEW_CSV, generate_patches=True):
    """
    Reads human_review_sheet.csv and:
    1) Keeps (or promotes/moves) confirmed TP items in verified_reports
    2) Moves FP / ERROR / INVALID items from verified_reports to false_positive_reports
    3) Opens remaining confirmed TP Markdown reports in verified_reports to generate and save secure patch code
    4) Synchronizes human verification results to human_verified.jsonl
    """
    if not os.path.exists(in_csv):
        return {}

    os.makedirs(VERIFIED_REPORT_DIR, exist_ok=True)
    os.makedirs(FP_REPORT_DIR, exist_ok=True)

    rows = []
    with open(in_csv, "r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            rows.append(row)

    reviewed_rows = [r for r in rows if (r.get("human_verdict") or "").strip()]
    if not reviewed_rows:
        return {}

    moved_to_fp = 0
    promoted_to_tp = 0
    tp_meta = {}
    fp_or_err_cases = {}

    for row in reviewed_rows:
        verdict = (row.get("human_verdict") or "").strip().upper()
        case_name = (row.get("case_name") or "").strip()
        if not case_name:
            continue

        verified_path = os.path.join(VERIFIED_REPORT_DIR, f"{case_name}_VERIFIED.md")
        fp_path = os.path.join(FP_REPORT_DIR, f"{case_name}_FP.md")
        rep_file = (row.get("report_file") or "").strip()

        if verdict == "TP":
            tp_meta[case_name] = row
            if not os.path.exists(verified_path):
                # Item previously in false_positive_reports or Stage 1 reports promoted to TP by human review
                if os.path.exists(fp_path):
                    shutil.move(fp_path, verified_path)
                    promoted_to_tp += 1
                elif rep_file and os.path.exists(rep_file):
                    shutil.copy2(rep_file, verified_path)
                    promoted_to_tp += 1
        elif verdict in ("FP", "ERROR", "INVALID"):
            fp_or_err_cases[case_name] = verdict
            if os.path.exists(verified_path):
                suffix = "FP" if verdict == "FP" else verdict
                dst_path = os.path.join(FP_REPORT_DIR, f"{case_name}_{suffix}.md")
                shutil.move(verified_path, dst_path)
                moved_to_fp += 1

    print("\n" + "=" * 60)
    print("[Phase 3-1] Organizing Reports Based on human_review_sheet.csv")
    print("=" * 60)
    print(f" - Human-confirmed TP (kept in verified_reports)             : {len(tp_meta)} (promoted +{promoted_to_tp})")
    print(f" - Human-confirmed FP/ERROR/INVALID (moved to false_positive): {len(fp_or_err_cases)} (moved now {moved_to_fp})")

    # Generate and save secure patch code for confirmed TP Markdown reports remaining in verified_reports
    generated_patches = {}
    if generate_patches and tp_meta:
        print("\n" + "=" * 60)
        print("[Phase 3-2] Generating Secure Patch Code for Confirmed TP Reports (verified_reports)")
        print("=" * 60)
        tp_case_list = sorted(tp_meta.keys())
        gen_cnt = 0
        skip_cnt = 0

        for idx, case_name in enumerate(tp_case_list, 1):
            verified_path = os.path.join(VERIFIED_REPORT_DIR, f"{case_name}_VERIFIED.md")
            if not os.path.exists(verified_path):
                print(f"  [{idx}/{len(tp_case_list)}] Skipped (MD file missing): {case_name}")
                continue

            with open(verified_path, "r", encoding="utf-8", errors="replace") as f:
                md_text = f.read()

            if _has_generated_patch(md_text):
                skip_cnt += 1
                m = re.search(
                    r"##\s*4\.\s*Secure Coding Patch Code\s*\n(.*?)(?:\n---|\n##\s*5\.|\Z)",
                    md_text, re.DOTALL
                )
                if m:
                    generated_patches[case_name] = m.group(1).replace(PATCH_GENERATED_MARKER, "").strip()
                print(f"  [{idx}/{len(tp_case_list)}] Skipped (patch already generated): {case_name}")
                continue

            row = tp_meta[case_name]
            owasp = (row.get("human_owasp") or "").strip()
            reason = (row.get("human_reason") or "").strip()
            print(f"  [{idx}/{len(tp_case_list)}] Generating patch code: {case_name} ...", end=" ", flush=True)
            try:
                patch_content = _generate_patch_for_report(case_name, md_text, owasp=owasp, human_reason=reason)
                updated_md = _upsert_patch_section(md_text, patch_content)
                with open(verified_path, "w", encoding="utf-8") as f:
                    f.write(updated_md)
                generated_patches[case_name] = patch_content
                gen_cnt += 1
                print("Done")
            except Exception as e:
                print(f"Failed ({e})")

        print(f"[*] Patch generation summary: newly generated {gen_cnt} / existing kept {skip_cnt}")

    # Auto-sync human_review_sheet.csv -> human_verified.jsonl (including generated patches)
    target_report_dir = _find_latest_report_dir()
    human_records = []
    for row in reviewed_rows:
        verdict = (row.get("human_verdict") or "").strip().upper()
        case_name = (row.get("case_name") or "").strip()
        method = (row.get("method") or "GET").strip()
        endpoint = (row.get("endpoint") or "").strip()
        handler = (row.get("handler") or "").strip()
        owasp = (row.get("human_owasp") or "").strip() or "OWASP API Security Top 10"
        reason = (row.get("human_reason") or "").strip()
        rep_file = (row.get("report_file") or "").strip()

        if verdict in ("INVALID", "ERROR"):
            human_records.append({
                "case_name": case_name,
                "label": "HUMAN_INVALID",
                "messages": [],
            })
            continue

        spec_text = ""
        cand_md = os.path.join(target_report_dir, f"{case_name}.md")
        if os.path.exists(cand_md):
            spec_text = open(cand_md, encoding="utf-8", errors="replace").read()[:3000]
        elif rep_file and os.path.exists(rep_file):
            spec_text = open(rep_file, encoding="utf-8", errors="replace").read()[:3000]
        else:
            spec_text = f"# API Specification & Security Analysis: `{method} {endpoint}`\n- **Handler**: `{handler}`"

        if verdict == "TP":
            reason_txt = reason or "Manual API testing (curl) in a real environment reproduced the vulnerability with an unauthenticated or unauthorized account."
            patch_txt = generated_patches.get(case_name) or (
                "Enforce authentication token validation (`@jwt_required()`) and object/function-level authorization checks (verifying resource ownership or admin role) on the server side, returning `403 Forbidden` when permissions are insufficient."
            )
            human_records.append({
                "case_name": case_name,
                "label": "HUMAN_TP",
                "messages": [
                    {
                        "role": "system",
                        "content": "You are an enterprise backend API security auditing expert. Report only actually reproducible security flaws as [VERDICT: VULNERABLE] with supporting evidence and remediation."
                    },
                    {
                        "role": "user",
                        "content": f"Review the following API specification and code analysis to determine whether a vulnerability exists and suggest remediation.\n\n{spec_text}"
                    },
                    {
                        "role": "assistant",
                        "content": (
                            f"[VERDICT: VULNERABLE]\n\n"
                            f"### OWASP Category\n{owasp}\n\n"
                            f"### Real-Environment Manual Verification Result (Confirmed TP)\n"
                            f"- Target API: `{method} {endpoint}` (`{handler}`)\n"
                            f"- Verification Evidence: {reason_txt}\n\n"
                            f"### Secure Coding Patch\n{patch_txt}"
                        )
                    }
                ]
            })
        elif verdict == "FP":
            reason_txt = reason or "Manual API testing (curl) in a real environment confirmed that authorization and defensive logic work properly and the vulnerability is not reproducible."
            human_records.append({
                "case_name": case_name,
                "label": "HUMAN_FP",
                "messages": [
                    {
                        "role": "system",
                        "content": "You are an enterprise backend API security auditing expert. Report only actually reproducible security flaws as [VERDICT: VULNERABLE], and output [VERDICT: SAFE] when no clear flaw exists."
                    },
                    {
                        "role": "user",
                        "content": f"Review the following API specification and code analysis to determine whether a vulnerability exists.\n\n{spec_text}"
                    },
                    {
                        "role": "assistant",
                        "content": (
                            f"[VERDICT: SAFE]\n\n"
                            f"Manual verification in a real environment confirmed that this API (`{method} {endpoint}`) is a false positive and the reported vulnerability is not reproducible.\n\n"
                            f"### Safety Verification Evidence\n{reason_txt}"
                        )
                    }
                ]
            })

    if human_records:
        with open(HUMAN_DATASET, "w", encoding="utf-8") as out:
            for rec in human_records:
                out.write(json.dumps(rec, ensure_ascii=False) + "\n")

    return generated_patches


def build_balanced_dataset(fp_ratio=1.5, human_weight=2, seed=42, generate_patches=True):
    """
    1) Reads human_review_sheet.csv to organize verified_reports / false_positive_reports,
       and generates & saves secure patch code for confirmed TP reports.
    2) Merges True Positives (TP), False Positive corrections (FP -> SAFE), working QA test code (QA_CODE),
       and human-verified golden labels (HUMAN_TP / HUMAN_FP / HUMAN_INVALID).
    - Human-verified labels override AI auto-labels and are weighted by human_weight.
    - Cases marked HUMAN_INVALID (hallucinated/error APIs) are excluded from AI auto-samples as well.
    """
    sync_human_review_and_patches(in_csv=HUMAN_REVIEW_CSV, generate_patches=generate_patches)

    human_list = _load_dedup_jsonl(HUMAN_DATASET)
    human_override_keys = {r.get("case_name") for r in human_list if r.get("case_name")}
    human_valid = [r for r in human_list if r.get("label") in ("HUMAN_TP", "HUMAN_FP") and r.get("messages")]

    tp_list = [r for r in _load_dedup_jsonl(TP_DATASET) if r.get("case_name") not in human_override_keys]
    fp_list = [r for r in _load_dedup_jsonl(FP_DATASET) if r.get("case_name") not in human_override_keys]
    qa_code_list = [
        r for r in _load_dedup_jsonl(QA_CODE_DATASET)
        if (r.get("case_name") or "").replace("__qa_code", "") not in {
            h.get("case_name") for h in human_list if h.get("label") == "HUMAN_INVALID"
        }
    ]

    if not tp_list and not fp_list and not qa_code_list and not human_valid:
        print("[Phase 3] No TP/FP/QA_CODE/HUMAN training samples available to merge yet.")
        return

    rng = random.Random(seed)
    rng.shuffle(tp_list)
    rng.shuffle(fp_list)
    rng.shuffle(qa_code_list)

    if tp_list and fp_list:
        max_fp = max(1, int(len(tp_list) * fp_ratio))
        selected_fp = fp_list[:max_fp]
    else:
        selected_fp = fp_list

    weighted_human = human_valid * max(1, int(human_weight))
    merged = tp_list + selected_fp + qa_code_list + weighted_human
    rng.shuffle(merged)

    with open(MERGED_DATASET, "w", encoding="utf-8") as out:
        for rec in merged:
            # Save in standard {"messages": [...]} format for fine-tuning framework compatibility
            out.write(json.dumps({"messages": rec["messages"]}, ensure_ascii=False) + "\n")

    h_tp = sum(1 for r in human_valid if r.get("label") == "HUMAN_TP")
    h_fp = sum(1 for r in human_valid if r.get("label") == "HUMAN_FP")
    h_inv = sum(1 for r in human_list if r.get("label") == "HUMAN_INVALID")

    print("\n" + "=" * 60)
    print("[Phase 3] API_Fine_Tuning Balanced Dataset Build Complete")
    print("=" * 60)
    print(f" - Human Golden Labels (x{human_weight}) : TP {h_tp} / FP {h_fp} / Excluded (Error/Invalid) {h_inv}")
    print(f" - AI TP Samples           : {len(tp_list)}")
    print(f" - AI FP Correction Samples: {len(selected_fp)} (ratio-adjusted from {len(fp_list)})")
    print(f" - QA_CODE (Passing Tests) : {len(qa_code_list)}")
    print(f" - Final Training Dataset  : {MERGED_DATASET} (total {len(merged)})")


if __name__ == "__main__":
    build_balanced_dataset()
