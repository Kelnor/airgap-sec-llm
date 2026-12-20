#!/usr/bin/env python3
"""
Patches the `tools | tojson` Jinja template inside a GGUF file's `tokenizer.chat_template` metadata
in-place with a safe ChatML template of identical byte length to prevent Ollama llama-server crashes.
"""
import sys
import struct

SAFE_CHATML = (
    "{%- for message in messages %}"
    "{{- '<|im_start|>' + message['role'] + '\\n' + message['content'] + '<|im_end|>\\n' }}"
    "{%- endfor %}"
    "{%- if add_generation_prompt %}"
    "{{- '<|im_start|>assistant\\n' }}"
    "{%- endif %}"
)

KEY_BYTES = b"tokenizer.chat_template"


def patch_gguf(gguf_path: str) -> None:
    with open(gguf_path, "r+b") as f:
        # Metadata section sits near the beginning of the file (within the first 32MB)
        head = f.read(32 * 1024 * 1024)
        idx = head.find(KEY_BYTES)
        if idx == -1:
            print("[*] tokenizer.chat_template key not found; no patch needed.")
            return

        # GGUF KV layout: [uint64 key_len][key_bytes][uint32 val_type=8(STRING)][uint64 str_len][str_bytes]
        type_offset = idx + len(KEY_BYTES)
        val_type, str_len = struct.unpack_from("<IQ", head, type_offset)
        if val_type != 8:
            raise ValueError(f"Unexpected metadata value type: {val_type} (expected STRING=8)")

        str_offset = type_offset + 12
        old_bytes = head[str_offset:str_offset + str_len]
        if b"tojson" not in old_bytes:
            print("[*] chat_template is already safe; skipping patch.")
            return

        safe_bytes = SAFE_CHATML.encode("utf-8")
        pad_len = str_len - len(safe_bytes)
        if pad_len < 4:
            raise ValueError(f"Existing template length ({str_len}) is shorter than new template ({len(safe_bytes)}); cannot patch in-place")

        # Pad with a Jinja comment ({# ... #}) to preserve the exact byte length
        patched_bytes = safe_bytes + b"{#" + (b" " * (pad_len - 4)) + b"#}"
        assert len(patched_bytes) == str_len

        f.seek(str_offset)
        f.write(patched_bytes)
        f.flush()
        print(f"[*] GGUF chat_template patched in-place! ({gguf_path}, {str_len} bytes preserved)")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 patch_gguf_template.py <model.gguf>")
        sys.exit(1)
    patch_gguf(sys.argv[1])
