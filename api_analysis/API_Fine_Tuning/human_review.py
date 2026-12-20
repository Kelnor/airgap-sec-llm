#!/usr/bin/env python3
"""
Human-in-the-Loop (HITL) Manual Verification Management Tool
1) export: Sorts APIs for Round 1/Round 2 cross-comparison by priority and generates human_review_sheet.csv
2) apply : Converts human-entered human_verdict (TP / FP / INVALID) into golden labels (human_verified.jsonl),
           then invokes build_dataset.py to override AI auto-labels and prioritize them in merged_train.jsonl
"""
import os
import re
import sys
import csv
import glob
import json
import argparse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
from config import (
    REPORT_DIR, SANDBOX_BASE, VERIFIED_REPORT_DIR, FP_REPORT_DIR,
    HUMAN_DATASET, HUMAN_REVIEW_CSV
)
from API_Fine_Tuning.build_dataset import build_balanced_dataset


def _extract_api_key_from_text(txt):
    m = re.search(r"# API Specification & Security Analysis:\s*`([^`]+)`", txt or "")
    h = re.search(r"\*\*Handler\*\*:\s*`([^`]+)`", txt or "")
    api_sig = m.group(1).strip() if m else ""
    handler = h.group(1).strip() if h else ""
    if api_sig:
        parts = api_sig.split(None, 1)
        if len(parts) == 2:
            method = parts[0].upper()
            path = parts[1].split("?")[0].rstrip("/")
            norm_path = re.sub(r"<[^>]+>|\{[^}]+\}", "{id}", path)
            return method, norm_path, handler, f"{method} {norm_path}"
    return "GET", "/api/unknown", handler, ""


def _load_round1_snapshot(snapshot_path):
    r1_tp, r1_fp = {}, {}
    if not snapshot_path or not os.path.exists(snapshot_path):
        return r1_tp, r1_fp
    with open(snapshot_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            msgs = obj.get("messages", [])
            if len(msgs) < 3:
                continue
            u, a = msgs[1]["content"], msgs[2]["content"]
            if "===TEST_CODE===" in a:
                continue
            method, norm_path, handler, key = _extract_api_key_from_text(u)
            if not key:
                continue
            if a.startswith("[VERDICT: VULNERABLE]"):
                r1_tp[key] = {"method": method, "endpoint": norm_path, "handler": handler, "report_snippet": u}
            elif a.startswith("[VERDICT: SAFE]"):
                r1_fp[key] = {"method": method, "endpoint": norm_path, "handler": handler, "report_snippet": u}
    return r1_tp, r1_fp


def _find_latest_r1_snapshot():
    snap_dir = os.path.join(os.path.dirname(BASE_DIR), "fintuning_pipeline", "merged_dataset")
    snaps = sorted(glob.glob(os.path.join(snap_dir, "whiterabbit-api_*.jsonl")))
    return snaps[-1] if snaps else ""


def _find_latest_report_dir():
    dirs = [d for d in sorted(glob.glob(os.path.join(REPORT_DIR, "*"))) if os.path.isdir(d)]
    return dirs[-1] if dirs else REPORT_DIR


def export_review_csv(r1_snapshot=None, target_report_dir=None, out_csv=HUMAN_REVIEW_CSV):
    r1_snapshot = r1_snapshot or _find_latest_r1_snapshot()
    target_report_dir = target_report_dir or _find_latest_report_dir()

    r1_tp, r1_fp = _load_round1_snapshot(r1_snapshot)

    proc_path = os.path.join(SANDBOX_BASE, "processed_cases.json")
    r2_proc = json.load(open(proc_path, encoding="utf-8")) if os.path.exists(proc_path) else {}

    r2_meta = {}
    for md in sorted(glob.glob(os.path.join(target_report_dir, "*.md"))):
        if os.path.basename(md) == "global_security_context.md":
            continue
        cname = os.path.splitext(os.path.basename(md))[0]
        txt = open(md, encoding="utf-8", errors="replace").read()
        method, norm_path, handler, key = _extract_api_key_from_text(txt)
        if not key:
            key = cname
        v_1b = "SAFE" if "[VERDICT: SAFE]" in txt else ("VULNERABLE" if "[VERDICT: VULNERABLE]" in txt else "OTHER")
        st_2 = r2_proc.get(cname, f"1B_{v_1b}")
        rep_ref = os.path.join(VERIFIED_REPORT_DIR, f"{cname}_VERIFIED.md")
        if not os.path.exists(rep_ref):
            fp_ref = os.path.join(FP_REPORT_DIR, f"{cname}_FP.md")
            rep_ref = fp_ref if os.path.exists(fp_ref) else md
        r2_meta[key] = {
            "method": method, "endpoint": norm_path, "handler": handler,
            "case_name": cname, "r2_status": st_2, "report_file": rep_ref,
        }

    # Preserve previously entered human_verdict values if present
    prev_human = {}
    if os.path.exists(out_csv):
        with open(out_csv, "r", encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                k = f"{row.get('method', '')} {row.get('endpoint', '')}".strip()
                if row.get("human_verdict", "").strip():
                    prev_human[k] = (
                        row.get("human_verdict", "").strip(),
                        row.get("human_owasp", "").strip(),
                        row.get("human_reason", "").strip(),
                    )

    s1_tp = set(r1_tp.keys())
    s1_fp = set(r1_fp.keys())
    s2_tp = {k for k, v in r2_meta.items() if v["r2_status"] == "verified"}

    rows = []

    def add_row(group, key):
        m2 = r2_meta.get(key)
        m1 = r1_tp.get(key) or r1_fp.get(key) or {}
        method = (m2 or m1).get("method", "GET")
        endpoint = (m2 or m1).get("endpoint", key)
        handler = (m2 or m1).get("handler", "")
        r1_st = "TP" if key in s1_tp else ("FP" if key in s1_fp else "ERR/NONE")
        r2_st = m2["r2_status"] if m2 else "NOT_EXTRACTED"
        cname = m2["case_name"] if m2 else re.sub(r"[^A-Za-z0-9._-]+", "_", f"{method}__{endpoint}__{handler}")[:120]
        rep_file = m2["report_file"] if m2 else "(Not extracted in Round 2 - see source code)"
        hv, ho, hr = prev_human.get(key, ("", "", ""))
        rows.append({
            "no": len(rows) + 1,
            "group": group,
            "method": method,
            "endpoint": endpoint,
            "handler": handler,
            "round1_status": r1_st,
            "round2_status": r2_st,
            "case_name": cname,
            "report_file": rep_file,
            "human_verdict": hv,
            "human_owasp": ho,
            "human_reason": hr,
        })

    for k in sorted(s1_tp & s2_tp):
        add_row("1_BOTH_TP", k)
    for k in sorted(s2_tp - s1_tp - s1_fp):
        add_row("2_R1_ERR_NONE_R2_TP", k)
    for k in sorted(s2_tp & s1_fp):
        add_row("3_R1_FP_R2_TP", k)
    for k in sorted(s1_tp - s2_tp):
        add_row("4_R1_TP_R2_MISSING", k)

    fieldnames = [
        "no", "group", "method", "endpoint", "handler",
        "round1_status", "round2_status", "case_name", "report_file",
        "human_verdict", "human_owasp", "human_reason"
    ]
    with open(out_csv, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"[*] Stage 3 human review sheet generated: {out_csv} (total {len(rows)} items)")
    print("    - Enter one of TP (confirmed vulnerable) / FP (safe / false positive) / ERROR (analysis/QA error) / INVALID (hallucinated API) in the human_verdict column,")
    print("      and record actual curl test results (e.g., 200 OK deleted / 403 Forbidden blocked) in the human_reason column.")
    print("    - Afterwards, run `python3 API_Fine_Tuning/build_dataset.py` (or `human_review.py apply`) to keep only TP items in verified_reports,")
    print("      auto-generate secure patch code, move FP/ERROR items to false_positive_reports, and update the training dataset.")


def apply_human_reviews(in_csv=HUMAN_REVIEW_CSV, out_jsonl=HUMAN_DATASET):
    if not os.path.exists(in_csv):
        print(f"[!] Review sheet not found: {in_csv}")
        print("    Please run `python3 API_Fine_Tuning/human_review.py export` first to generate the sheet.")
        sys.exit(1)

    target_report_dir = _find_latest_report_dir()
    tp_cnt = fp_cnt = inv_cnt = skip_cnt = 0
    records = []

    with open(in_csv, "r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            verdict = (row.get("human_verdict") or "").strip().upper()
            if not verdict:
                skip_cnt += 1
                continue

            case_name = (row.get("case_name") or "").strip()
            method = (row.get("method") or "GET").strip()
            endpoint = (row.get("endpoint") or "").strip()
            handler = (row.get("handler") or "").strip()
            owasp = (row.get("human_owasp") or "").strip() or "OWASP API Security Top 10"
            reason = (row.get("human_reason") or "").strip()
            rep_file = (row.get("report_file") or "").strip()

            # Load original Stage 1 analysis spec (user context for training)
            spec_text = ""
            cand_md = os.path.join(target_report_dir, f"{case_name}.md")
            if os.path.exists(cand_md):
                spec_text = open(cand_md, encoding="utf-8", errors="replace").read()[:3000]
            elif rep_file and os.path.exists(rep_file):
                spec_text = open(rep_file, encoding="utf-8", errors="replace").read()[:3000]
            else:
                spec_text = f"# API Specification & Security Analysis: `{method} {endpoint}`\n- **Handler**: `{handler}`"

            if verdict in ("INVALID", "ERROR"):
                inv_cnt += 1
                records.append({
                    "case_name": case_name,
                    "label": "HUMAN_INVALID",
                    "messages": [],
                })
                continue

            if verdict == "TP":
                tp_cnt += 1
                reason_txt = reason or "Manual API testing (curl) in a real environment reproduced the vulnerability with an unauthenticated or unauthorized account."
                records.append({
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
                                f"### Secure Coding Recommendation\n"
                                f"Enforce authentication token validation (`@jwt_required()`) and object/function-level authorization checks (verifying resource ownership or admin role) on the server side, returning `403 Forbidden` when permissions are insufficient."
                            )
                        }
                    ]
                })
            elif verdict == "FP":
                fp_cnt += 1
                reason_txt = reason or "Manual API testing (curl) in a real environment confirmed that authorization and defensive logic work properly and the vulnerability is not reproducible."
                records.append({
                    "case_name": case_name,
                    "label": "HUMAN_FP",
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are an enterprise backend API security auditing expert. Report only actually reproducible security flaws as [VERDICT: VULNERABLE], and output [VERDICT: SAFE] when no clear flaw exists."
                        },
                        {
                            "role": "user",
                            "content": f"Review the following API specification and code analysis to determine whether a vulnerability exists and suggest remediation if needed.\n\n{spec_text}"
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
            else:
                print(f"[!] Ignoring unknown verdict: {verdict} ({method} {endpoint})")
                skip_cnt += 1

    with open(out_jsonl, "w", encoding="utf-8") as out:
        for rec in records:
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")

    print(f"\n[*] Human review results applied -> {out_jsonl}")
    print(f"    - Confirmed TP (HUMAN_TP)  : {tp_cnt}")
    print(f"    - Confirmed FP (HUMAN_FP)  : {fp_cnt}")
    print(f"    - Excluded (INVALID/ERROR) : {inv_cnt} (also excluded from auto-labels)")
    print(f"    - Skipped (blank)          : {skip_cnt}")

    if tp_cnt + fp_cnt + inv_cnt > 0:
        build_balanced_dataset()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Human-in-the-Loop manual verification management tool")
    parser.add_argument("action", choices=["export", "apply"], help="export: generate CSV sheet / apply: apply verdicts to training data")
    parser.add_argument("--r1-snapshot", default="", help="Path to Round 1 snapshot JSONL (defaults to latest)")
    args = parser.parse_args()

    if args.action == "export":
        export_review_csv(r1_snapshot=args.r1_snapshot or None)
    else:
        apply_human_reviews()
