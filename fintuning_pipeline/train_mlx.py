#!/usr/bin/env python3
"""
MLX LoRA Fine-Tuning Script for Mac (Apple Silicon)
- Splits merged_train.jsonl into train.jsonl / valid.jsonl, runs mlx_lm.lora training, and fuses with mlx_lm.fuse
"""
import os
import sys
import json
import random
import argparse
import subprocess


def main():
    parser = argparse.ArgumentParser(description="WhiteRabbitNeo MLX LoRA Fine-Tuning (Apple Silicon)")
    parser.add_argument("--dataset", required=True, help="Path to training JSONL (messages format)")
    parser.add_argument("--base-model", default=os.environ.get("BASE_MODEL", "WhiteRabbitNeo/WhiteRabbitNeo-V3-7B"))
    parser.add_argument("--adapter-dir", required=True, help="Directory to save LoRA adapters")
    parser.add_argument("--build-dir", required=True, help="Directory to save the merged model")
    parser.add_argument("--iters", type=int, default=int(os.environ.get("MLX_ITERS", "200")))
    parser.add_argument("--batch-size", type=int, default=int(os.environ.get("BATCH_SIZE", "1")))
    parser.add_argument("--lr", type=float, default=float(os.environ.get("LR", "1e-4")))
    args = parser.parse_args()

    os.makedirs(args.adapter_dir, exist_ok=True)
    os.makedirs(args.build_dir, exist_ok=True)

    rows = []
    with open(args.dataset, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    if len(rows) < 2:
        raise ValueError(f"MLX training requires at least 2 samples (got {len(rows)})")

    random.Random(42).shuffle(rows)
    val_count = max(1, int(len(rows) * 0.1))
    valid_rows = rows[:val_count]
    train_rows = rows[val_count:]

    mlx_data_dir = os.path.join(args.adapter_dir, "mlx_data")
    os.makedirs(mlx_data_dir, exist_ok=True)
    for fname, subset in (("train.jsonl", train_rows), ("valid.jsonl", valid_rows)):
        with open(os.path.join(mlx_data_dir, fname), "w", encoding="utf-8") as out:
            for r in subset:
                out.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"[*] Starting MLX LoRA training (train={len(train_rows)}, valid={len(valid_rows)}, iters={args.iters})")
    subprocess.run([
        sys.executable, "-m", "mlx_lm.lora",
        "--model", args.base_model,
        "--train",
        "--data", mlx_data_dir,
        "--adapter-path", args.adapter_dir,
        "--iters", str(args.iters),
        "--batch-size", str(args.batch_size),
        "--learning-rate", str(args.lr),
    ], check=True)

    fused_dir = os.path.join(args.build_dir, "fused_model")
    print(f"[*] Starting MLX model fusion -> {fused_dir}")
    subprocess.run([
        sys.executable, "-m", "mlx_lm.fuse",
        "--model", args.base_model,
        "--adapter-path", args.adapter_dir,
        "--save-path", fused_dir,
    ], check=True)
    print(f"[*] MLX fusion complete: {fused_dir}")


if __name__ == "__main__":
    main()
