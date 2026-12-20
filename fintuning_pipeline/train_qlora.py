#!/usr/bin/env python3
"""
QLoRA Fine-Tuning Script for NVIDIA GPU (Windows WSL / Linux)
- Applies 4-bit QLoRA + bf16 + Gradient Checkpointing for stable 7B training on 8-24GB GPUs (e.g., RTX 5070 12GB VRAM)
- Uses Unsloth for single-pass training + Q4_K_M GGUF export when installed; falls back to standard TRL/PEFT otherwise
"""
import os
import sys
import json
import argparse
from datetime import datetime


def load_jsonl_messages(dataset_path):
    rows = []
    with open(dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if "messages" in obj and isinstance(obj["messages"], list):
                rows.append({"messages": obj["messages"]})
    if not rows:
        raise ValueError(f"No trainable messages samples found in: {dataset_path}")
    return rows


def train_with_unsloth(args, rows):
    from unsloth import FastLanguageModel
    from trl import SFTTrainer, SFTConfig
    from datasets import Dataset
    import torch

    print(f"[*] Starting training in Unsloth QLoRA mode (Base: {args.base_model})")
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=args.base_model,
        max_seq_length=args.max_seq_len,
        dtype=None,
        load_in_4bit=True,
    )

    model = FastLanguageModel.get_peft_model(
        model,
        r=args.lora_r,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_alpha=args.lora_r * 2,
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
        random_state=42,
    )

    def format_chat(example):
        text = tokenizer.apply_chat_template(
            example["messages"], tokenize=False, add_generation_prompt=False
        )
        return {"text": text}

    ds = Dataset.from_list(rows).map(format_chat)

    use_bf16 = torch.cuda.is_available() and torch.cuda.is_bf16_supported()
    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=ds,
        args=SFTConfig(
            dataset_text_field="text",
            max_seq_length=args.max_seq_len,
            per_device_train_batch_size=args.batch_size,
            gradient_accumulation_steps=args.grad_accum,
            warmup_steps=5,
            num_train_epochs=args.epochs,
            learning_rate=args.lr,
            bf16=use_bf16,
            fp16=not use_bf16,
            logging_steps=5,
            optim="adamw_8bit",
            weight_decay=0.01,
            lr_scheduler_type="cosine",
            seed=42,
            output_dir=args.adapter_dir,
            report_to="none",
        ),
    )

    trainer.train()
    model.save_pretrained(args.adapter_dir)
    tokenizer.save_pretrained(args.adapter_dir)
    print(f"[*] LoRA adapter saved: {args.adapter_dir}")

    # Replace with a safe ChatML template to prevent `tools | tojson` parser crashes in Ollama llama-server
    tokenizer.chat_template = (
        "{%- for message in messages %}"
        "{{- '<|im_start|>' + message['role'] + '\\n' + message['content'] + '<|im_end|>\\n' }}"
        "{%- endfor %}"
        "{%- if add_generation_prompt %}"
        "{{- '<|im_start|>assistant\\n' }}"
        "{%- endif %}"
    )
    print(f"[*] Starting GGUF ({args.quant}) conversion and merge -> {args.build_dir}")
    model.save_pretrained_gguf(
        args.build_dir,
        tokenizer,
        quantization_method=args.quant,
    )


def train_with_peft(args, rows):
    import torch
    from datasets import Dataset
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from trl import SFTTrainer, SFTConfig

    print(f"[*] Starting training in standard Transformers+PEFT+TRL QLoRA mode (Base: {args.base_model})")
    use_bf16 = torch.cuda.is_available() and torch.cuda.is_bf16_supported()
    compute_dtype = torch.bfloat16 if use_bf16 else torch.float16

    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=compute_dtype,
    )

    tokenizer = AutoTokenizer.from_pretrained(args.base_model, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        quantization_config=bnb_config,
        device_map="auto",
        torch_dtype=compute_dtype,
    )
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model)

    lora_config = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_r * 2,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
    )
    model = get_peft_model(model, lora_config)

    def format_chat(example):
        text = tokenizer.apply_chat_template(
            example["messages"], tokenize=False, add_generation_prompt=False
        )
        return {"text": text}

    ds = Dataset.from_list(rows).map(format_chat)

    trainer = SFTTrainer(
        model=model,
        processing_class=tokenizer,
        train_dataset=ds,
        args=SFTConfig(
            dataset_text_field="text",
            max_length=args.max_seq_len,
            per_device_train_batch_size=args.batch_size,
            gradient_accumulation_steps=args.grad_accum,
            warmup_steps=5,
            num_train_epochs=args.epochs,
            learning_rate=args.lr,
            bf16=use_bf16,
            fp16=not use_bf16,
            logging_steps=5,
            optim="paged_adamw_8bit",
            lr_scheduler_type="cosine",
            seed=42,
            output_dir=args.adapter_dir,
            report_to="none",
        ),
    )

    trainer.train()
    model.save_pretrained(args.adapter_dir)
    tokenizer.save_pretrained(args.adapter_dir)
    print(f"[*] LoRA adapter saved: {args.adapter_dir}")
    print("[!] Unsloth is not installed; skipping automatic GGUF conversion. Proceed using Ollama ADAPTER or llama.cpp GGUF conversion.")


def main():
    parser = argparse.ArgumentParser(description="WhiteRabbitNeo QLoRA Fine-Tuning (NVIDIA GPU)")
    parser.add_argument("--dataset", required=True, help="Path to training JSONL (messages format)")
    parser.add_argument("--base-model", default=os.environ.get("BASE_MODEL", "WhiteRabbitNeo/WhiteRabbitNeo-V3-7B"))
    parser.add_argument("--adapter-dir", required=True, help="Directory to save LoRA adapters")
    parser.add_argument("--build-dir", required=True, help="Directory for GGUF output")
    parser.add_argument("--epochs", type=int, default=int(os.environ.get("EPOCHS", "1")))
    parser.add_argument("--lr", type=float, default=float(os.environ.get("LR", "5e-5")))
    parser.add_argument("--lora-r", type=int, default=int(os.environ.get("LORA_R", "8")))
    parser.add_argument("--batch-size", type=int, default=int(os.environ.get("BATCH_SIZE", "1")))
    parser.add_argument("--grad-accum", type=int, default=int(os.environ.get("GRAD_ACCUM", "8")))
    parser.add_argument("--max-seq-len", type=int, default=int(os.environ.get("MAX_SEQ_LEN", "2048")))
    parser.add_argument("--quant", default=os.environ.get("QUANT", "q4_k_m"))
    args = parser.parse_args()

    os.makedirs(args.adapter_dir, exist_ok=True)
    os.makedirs(args.build_dir, exist_ok=True)

    rows = load_jsonl_messages(args.dataset)
    print(f"[*] Loaded training samples: {len(rows)} ({args.dataset})")

    try:
        import unsloth  # noqa: F401
        train_with_unsloth(args, rows)
    except ImportError:
        train_with_peft(args, rows)


if __name__ == "__main__":
    main()
