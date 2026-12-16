#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AOV Bytes Tool - Giải mã / mã hóa file định dạng 22 4A 67 00
của Arena of Valor / Liên Quân Mobile.

Chỉ dùng cho mục đích học tập, nghiên cứu định dạng file và mod cá nhân.
Không sử dụng để gian lận hoặc phát tán tài nguyên có bản quyền.
"""

import sys
import struct
import argparse
import time
from pathlib import Path
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

MAGIC = b"\x22\x4A\x67\x00"
BASE_KEY = bytes.fromhex("9964b1b06b038d7fb77db6a754908b73")
IV = b"\x00" * 16
BLOCK_SIZE = 16
IFIX_MAGIC = bytes.fromhex("D0DB2C0E465FD41F")


def get_stem(filename: str) -> str:
    """Lấy tên file dùng làm khóa.
    Ví dụ: Menu.xml -> Menu ; HeroSkin_2.bytes -> HeroSkin_2 ;
           Menu.xml.bytes -> Menu.
    """
    name = Path(filename).name
    lower = name.lower()
    if lower.endswith(".bytes"):
        name = name[:-6]
    return Path(name).stem


def make_key(stem: str) -> bytes:
    """Tạo khóa AES 16 byte từ tên file."""
    h = 0
    for ch in stem.upper():
        h = ((h * 31) + ord(ch)) & 0xFFFFFFFF
    key = bytearray(BASE_KEY)
    for i in range(16):
        key[i] ^= (h >> ((i & 3) * 8)) & 0xFF
    return bytes(key)


def decrypt_bytes(data: bytes, stem: str) -> bytes:
    if len(data) < 8 or data[:4] != MAGIC:
        raise ValueError("Không phải định dạng 22 4A 67 00")

    orig_size = struct.unpack("<I", data[4:8])[0]
    ciphertext = data[8:]

    if len(ciphertext) == 0 or len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError(f"Độ dài phần mã hóa ({len(ciphertext)}) không chia hết cho 16")

    cipher = AES.new(make_key(stem), AES.MODE_CBC, iv=IV)
    plain = cipher.decrypt(ciphertext)

    try:
        unpadded = unpad(plain, BLOCK_SIZE)
        if len(unpadded) != orig_size and 0 < orig_size <= len(plain):
            unpadded = plain[:orig_size]
    except ValueError:
        if 0 < orig_size <= len(plain):
            unpadded = plain[:orig_size]
        else:
            raise ValueError("Sai khóa hoặc padding không hợp lệ")

    return unpadded


def encrypt_bytes(raw: bytes, stem: str) -> bytes:
    padded = pad(raw, BLOCK_SIZE)
    cipher = AES.new(make_key(stem), AES.MODE_CBC, iv=IV)
    ciphertext = cipher.encrypt(padded)
    return MAGIC + struct.pack("<I", len(raw)) + ciphertext


def guess_type(data: bytes) -> str:
    if data.startswith(b"<?xml") or data.startswith(b"<"):
        return "XML"
    if data.startswith(IFIX_MAGIC):
        return "IFix binary"
    if data.startswith(b"UnityFS") or data.startswith(b"UnityWeb"):
        return "Unity AssetBundle"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP/APK"
    if data.startswith(b"{"):
        return "JSON"
    return "Binary/Unknown"


def process_file(src: Path, dst: Path, mode: str, verify: bool = False):
    data = src.read_bytes()

    if mode == "decrypt":
        if len(data) < 4 or data[:4] != MAGIC:
            return "skip", "Không phải 22 4A 67 00", None
        raw = decrypt_bytes(data, get_stem(src.name))
        if verify:
            reenc = encrypt_bytes(raw, get_stem(src.name))
            if reenc != data:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(raw)
                return "warn", "Giải mã được nhưng roundtrip không khớp", guess_type(raw)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
        return "ok", f"{len(raw)} bytes", guess_type(raw)
    else:
        enc = encrypt_bytes(data, get_stem(src.name))
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(enc)
        return "ok", f"{len(enc)} bytes", "22 4A 67 00"


def run_batch(mode: str, src: Path, dst: Path, verify: bool):
    is_dir = src.is_dir()
    files = [p for p in src.rglob("*") if p.is_file()] if is_dir else [src]
    base = src if is_dir else src.parent

    ok = skip = err = warn = 0
    types = {}
    log_lines = []

    t0 = time.time()
    for f in files:
        rel = f.relative_to(base)
        out = dst / rel if is_dir else dst
        try:
            status, msg, ftype = process_file(f, out, mode, verify)
        except Exception as e:
            status, msg, ftype = "error", str(e), None

        if status == "ok":
            ok += 1
            if ftype:
                types[ftype] = types.get(ftype, 0) + 1
            line = f"[OK] {rel} ({msg}) -> {ftype}"
        elif status == "skip":
            skip += 1
            line = f"[SKIP] {rel}: {msg}"
        elif status == "warn":
            warn += 1
            line = f"[WARN] {rel}: {msg}"
        else:
            err += 1
            line = f"[ERR] {rel}: {msg}"

        print(line)
        log_lines.append(line)

    elapsed = time.time() - t0
    summary = [
        "-" * 60,
        f"Hoàn tất sau {elapsed:.2f}s",
        f"Thành công: {ok} | Bỏ qua: {skip} | Cảnh báo: {warn} | Lỗi: {err}",
    ]
    for k, v in sorted(types.items(), key=lambda x: -x[1]):
        summary.append(f"  - {k}: {v}")
    print("\n".join(summary))
    log_lines.extend(summary)

    log_dir = dst if is_dir else dst.parent
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "summary.txt").write_text("\n".join(log_lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="AOV Bytes Tool - Giải mã / mã hóa file 22 4A 67 00 (Liên Quân Mobile)"
    )
    parser.add_argument("mode", choices=["decrypt", "encrypt", "giai-ma", "ma-hoa"])
    parser.add_argument("input", help="File hoặc thư mục đầu vào")
    parser.add_argument("-o", "--output", default=None, help="File hoặc thư mục đầu ra")
    parser.add_argument("--verify", action="store_true", help="Kiểm tra roundtrip khi giải mã")
    args = parser.parse_args()

    mode = "decrypt" if args.mode in ("decrypt", "giai-ma") else "encrypt"
    src = Path(args.input)
    if not src.exists():
        print(f"Không tìm thấy: {src}")
        sys.exit(1)

    if args.output:
        dst = Path(args.output)
    else:
        suffix = "_decoded" if mode == "decrypt" else "_encoded"
        if src.is_dir():
            dst = src.with_name(src.name + suffix)
        else:
            dst = src.with_name(src.stem + suffix + src.suffix)

    run_batch(mode, src, dst, args.verify)


if __name__ == "__main__":
    main()
