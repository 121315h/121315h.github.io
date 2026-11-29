#!/usr/bin/env python3
# sig_maker.py - 特征码生成与运行时搜索
# 用法: python3 sig_maker.py --binary libil2cpp.so --function Fire --output sigs.json

import argparse
import struct
import mmap
import os
import json
import subprocess
import tempfile
from pathlib import Path

# 预定义关键函数特征码 (IDA 风格)
PREDEFINED_SIGS = {
    "PlayerController_Update": {
        "pattern": "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 20 48 8B F9 48 8B 0D",
        "description": "PlayerController::Update entry"
    },
    "WeaponController_Fire": {
        "pattern": "40 53 48 83 EC 20 48 8B D9 48 8B 0D ? ? ? ? 48 85 C9",
        "description": "WeaponController::Fire entry"
    },
    "Camera_WorldToScreenPoint": {
        "pattern": "F3 0F 10 41 ? F3 0F 10 49 ? F3 0F 10 51 ? 0F 14 C0 0F 14 C9",
        "description": "Camera::WorldToScreenPoint"
    },
    "Entity_GetBonePosition": {
        "pattern": "48 89 5C 24 ? 57 48 83 EC 20 48 8B FA 48 8B D9 48 8B 0D",
        "description": "Entity::GetBonePosition"
    },
    "CharacterEntity_GetHealth": {
        "pattern": "48 8B 81 ? ? ? ? C3",
        "description": "CharacterEntity::get_Health (inline)"
    },
    "CharacterEntity_GetTeam": {
        "pattern": "48 8B 81 ? ? ? ? C3",
        "description": "CharacterEntity::get_Team (inline)"
    },
    "WeaponBase_GetSpread": {
        "pattern": "F3 0F 10 81 ? ? ? ? C3",
        "description": "WeaponBase::get_Spread"
    },
    "WeaponBase_GetRecoil": {
        "pattern": "F3 0F 10 81 ? ? ? ? C3",
        "description": "WeaponBase::get_Recoil"
    },
    "PlayerMovement_Move": {
        "pattern": "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 20 48 8B F2 48 8B F9",
        "description": "PlayerMovement::Move"
    },
    "PlayerShooting_Shoot": {
        "pattern": "40 53 48 83 EC 20 48 8B D9 48 8B 0D ? ? ? ? E8",
        "description": "PlayerShooting::Shoot"
    },
}

def parse_pattern(pattern_str):
    """解析 IDA 风格特征码"""
    bytes_list = []
    mask_list = []
    for token in pattern_str.split():
        if token in ("?", "??"):
            bytes_list.append(0)
            mask_list.append(0)
        else:
            bytes_list.append(int(token, 16))
            mask_list.append(0xFF)
    return bytes(bytes_list), bytes(mask_list)

def scan_binary(binary_path, pattern_bytes, mask_bytes):
    """在二进制文件中搜索特征码"""
    matches = []
    with open(binary_path, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            data = mm.read()

    pat_len = len(pattern_bytes)
    for i in range(len(data) - pat_len + 1):
        match = True
        for j in range(pat_len):
            if mask_bytes[j] and data[i + j] != pattern_bytes[j]:
                match = False
                break
        if match:
            matches.append(i)

    return matches

def extract_function_bytes(binary_path, offset, max_size=128):
    """提取函数前 N 字节用于生成特征码"""
    with open(binary_path, "rb") as f:
        f.seek(offset)
        return f.read(max_size)

def generate_signature(func_bytes, min_unique=16):
    """从函数字节生成特征码 (自动跳过可变字节)"""
    # 简单启发式：跳过常见可变指令
    # 实际应用需要反汇编分析
    sig_bytes = []
    mask_bytes = []

    i = 0
    while i < len(func_bytes) and len(sig_bytes) < 64:
        byte = func_bytes[i]

        # 跳过常见可变字节
        if byte in (0xCC, 0x90, 0x00):  # int3, nop, zero
            sig_bytes.append(0)
            mask_bytes.append(0)
        elif byte in (0x48, 0x4C, 0x4D, 0x49):  # REX 前缀
            sig_bytes.append(byte)
            mask_bytes.append(0xFF)
        elif i + 1 < len(func_bytes) and func_bytes[i] == 0x48 and func_bytes[i+1] in (0x8B, 0x89, 0x8D):
            # mov/lea 常见指令
            sig_bytes.extend(func_bytes[i:i+3])
            mask_bytes.extend([0xFF, 0xFF, 0xFF])
            i += 2
        else:
            sig_bytes.append(byte)
            mask_bytes.append(0xFF)

        i += 1

        if len(sig_bytes) >= min_unique:
            break

    return bytes(sig_bytes), bytes(mask_bytes)

def format_signature(pattern_bytes, mask_bytes):
    """格式化为 IDA 风格字符串"""
    parts = []
    for i in range(len(pattern_bytes)):
        if mask_bytes[i]:
            parts.append(f"{pattern_bytes[i]:02X}")
        else:
            parts.append("?")
    return " ".join(parts)

def find_with_ida(binary_path, function_name):
    """使用 IDA 查找函数并生成特征码"""
    # 生成临时 IDA 脚本
    script = f'''
import idc
import json

func = idc.find_func("{function_name}")
if func == idc.BADADDR:
    print("Function not found")
else:
    # 读取前 64 字节
    bytes = []
    for i in range(64):
        bytes.append(idc.get_wide_byte(func + i))

    result = {{
        "name": "{function_name}",
        "address": func,
        "bytes": bytes
    }}

    with open("/tmp/ida_sig_result.json", "w") as f:
        json.dump(result, f)
'''

    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write(script)
        script_path = f.name

    try:
        # 这里需要用户配置 IDA 路径
        ida_path = os.environ.get("IDA_PATH", "idat64")
        cmd = [ida_path, "-A", f"-S{script_path}", binary_path]
        subprocess.run(cmd, timeout=60, capture_output=True)

        if os.path.exists("/tmp/ida_sig_result.json"):
            with open("/tmp/ida_sig_result.json") as f:
                return json.load(f)
    except Exception as e:
        print(f"IDA error: {e}")
    finally:
        os.unlink(script_path)

    return None

def main():
    parser = argparse.ArgumentParser(description="DFM Signature Maker")
    parser.add_argument("--binary", required=True, help="Path to libil2cpp.so")
    parser.add_argument("--function", help="Function name to find")
    parser.add_argument("--offset", type=lambda x: int(x, 0), help="Direct offset to analyze")
    parser.add_argument("--output", default="sigs.json", help="Output JSON file")
    parser.add_argument("--list", action="store_true", help="List predefined signatures")
    parser.add_argument("--scan-all", action="store_true", help="Scan all predefined signatures")
    args = parser.parse_args()

    if args.list:
        for name, info in PREDEFINED_SIGS.items():
            print(f"{name}: {info['pattern']}")
            print(f"  -> {info['description']}")
        return

    results = {"binary": args.binary, "signatures": []}

    if args.scan_all:
        print("[+] Scanning all predefined signatures...")
        for name, info in PREDEFINED_SIGS.items():
            pattern_bytes, mask_bytes = parse_pattern(info["pattern"])
            matches = scan_binary(args.binary, pattern_bytes, mask_bytes)

            if matches:
                for match in matches:
                    print(f"[+] {name} found at 0x{match:x}")
                    results["signatures"].append({
                        "name": name,
                        "pattern": info["pattern"],
                        "offset": match,
                        "description": info["description"]
                    })
            else:
                print(f"[-] {name} not found")

    elif args.function:
        if args.function in PREDEFINED_SIGS:
            info = PREDEFINED_SIGS[args.function]
            pattern_bytes, mask_bytes = parse_pattern(info["pattern"])
            matches = scan_binary(args.binary, pattern_bytes, mask_bytes)

            if matches:
                for match in matches:
                    print(f"[+] {args.function} found at 0x{match:x}")
                    results["signatures"].append({
                        "name": args.function,
                        "pattern": info["pattern"],
                        "offset": match,
                        "description": info["description"]
                    })
            else:
                print(f"[-] {args.function} not found with predefined pattern")
                # 尝试用 IDA 查找
                ida_result = find_with_ida(args.binary, args.function)
                if ida_result:
                    func_bytes = ida_result.get("bytes", [])
                    if func_bytes:
                        sig_bytes, sig_mask = generate_signature(bytes(func_bytes))
                        print(f"[+] Generated signature: {format_signature(sig_bytes, sig_mask)}")
                        results["signatures"].append({
                            "name": args.function,
                            "pattern": format_signature(sig_bytes, sig_mask),
                            "offset": ida_result["address"],
                            "description": "Auto-generated"
                        })
        else:
            print(f"[-] Unknown function: {args.function}")
            return

    elif args.offset:
        # 直接分析指定偏移
        func_bytes = extract_function_bytes(args.binary, args.offset)
        sig_bytes, sig_mask = generate_signature(func_bytes)
        print(f"[+] Generated signature at 0x{args.offset:x}:")
        print(f"    {format_signature(sig_bytes, sig_mask)}")
        results["signatures"].append({
            "name": f"offset_0x{args.offset:x}",
            "pattern": format_signature(sig_bytes, sig_mask),
            "offset": args.offset,
            "description": "Auto-generated from offset"
        })

    # 保存结果
    with open(args.output, "w") as f:
        json.dump(results, f, indent=2)

    print(f"[+] Results saved to {args.output}")

if __name__ == "__main__":
    main()