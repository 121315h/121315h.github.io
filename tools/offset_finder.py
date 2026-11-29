#!/usr/bin/env python3
# offset_finder.py - IDA/Ghidra 自动化找偏移
# 用法: python3 offset_finder.py --ida /path/to/idat64 --binary libil2cpp.so --output dfm_offsets.h

import argparse
import subprocess
import os
import json
import re
from pathlib import Path

# DFM 关键类/方法模式
TARGET_PATTERNS = {
    "classes": [
        r"PlayerController",
        r"WeaponController",
        r"CharacterEntity",
        r"GameManager",
        r"EntityManager",
        r"NetworkManager",
        r"PlayerMovement",
        r"PlayerShooting",
        r"PlayerHealth",
        r"WeaponBase",
        r"GunWeapon",
        r"Projectile",
        r"Bullet",
        r"Hitbox",
    ],
    "methods": [
        r"Update", r"LateUpdate", r"FixedUpdate",
        r"Fire", r"Shoot", r"Aim", r"Reload", r"SwitchWeapon",
        r"GetSpread", r"GetRecoil", r"SetRecoil", r"AddSpread",
        r"TakeDamage", r"Heal", r"Die", r"Revive",
        r"GetHealth", r"SetHealth", r"GetMaxHealth",
        r"GetPosition", r"SetPosition", r"GetRotation",
        r"GetBonePosition", r"GetBoneTransform", r"GetEyePosition",
        r"IsAlive", r"IsDead", r"GetTeam", r"GetPlayerName",
        r"GetWeapon", r"GetCurrentWeapon", r"GetAmmo",
        r"WorldToScreenPoint", r"ScreenToWorldPoint",
        r"SendPacket", r"OnPacketReceived", r"RpcCall",
    ],
    "fields": [
        r"health", r"maxHealth", r"position", r"rotation",
        r"currentWeapon", r"ammo", r"spread", r"recoil",
        r"team", r"playerName", r"isAlive", r"isDead",
        r"transform", r"rigidbody", r"camera",
    ]
}

class OffsetFinder:
    def __init__(self, ida_path, binary_path):
        self.ida_path = ida_path
        self.binary_path = binary_path
        self.base_addr = None
        self.results = {}

    def run_ida_script(self, script_content):
        """运行 IDA Python 脚本"""
        script_file = "/tmp/ida_script.py"
        with open(script_file, "w") as f:
            f.write(script_content)

        cmd = [
            self.ida_path, "-A",
            f"-S{script_file}",
            self.binary_path
        ]

        print(f"[+] Running IDA: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if result.returncode != 0:
            print(f"[-] IDA error: {result.stderr}")
            return None

        # 读取输出文件
        output_file = "/tmp/ida_output.json"
        if os.path.exists(output_file):
            with open(output_file) as f:
                return json.load(f)
        return None

    def find_base_address(self):
        """查找镜像基址"""
        script = '''
import idc
import json

# 查找 libil2cpp 基址
base = idaapi.get_imagebase()
segments = []
for seg in idautils.Segments():
    name = idc.get_segm_name(seg)
    start = idc.get_segm_start(seg)
    end = idc.get_segm_end(seg)
    segments.append({"name": name, "start": start, "end": end})

output = {"base": base, "segments": segments}
with open("/tmp/ida_output.json", "w") as f:
    json.dump(output, f)
'''
        result = self.run_ida_script(script)
        if result:
            self.base_addr = result.get("base")
            print(f"[+] Image base: 0x{self.base_addr:x}")
        return self.base_addr

    def find_class_methods(self):
        """查找目标类和方法"""
        patterns_json = json.dumps(TARGET_PATTERNS)

        script = f'''
import idaapi
import idc
import json
import re

patterns = {patterns_json}
results = {{"classes": [], "methods": [], "fields": []}}

# 遍历所有类
for cls in idautils.Classes():
    cls_name = idc.get_class_name(cls)
    cls_ea = idc.get_class_addr(cls)

    # 检查类名
    for p in patterns["classes"]:
        if re.search(p, cls_name, re.I):
            methods = []
            for method in idautils.ClassMethods(cls):
                m_name = idc.get_func_name(method)
                m_ea = method
                for mp in patterns["methods"]:
                    if re.search(mp, m_name, re.I):
                        methods.append({{"name": m_name, "offset": m_ea - {self.base_addr or 0}}})

            fields = []
            for field in idautils.ClassFields(cls):
                f_name = idc.get_field_name(field)
                f_ea = field
                for fp in patterns["fields"]:
                    if re.search(fp, f_name, re.I):
                        fields.append({{"name": f_name, "offset": f_ea - {self.base_addr or 0}}})

            if methods or fields:
                results["classes"].append({{
                    "name": cls_name,
                    "address": cls_ea,
                    "offset": cls_ea - {self.base_addr or 0},
                    "methods": methods,
                    "fields": fields
                }})

# 导出
with open("/tmp/ida_output.json", "w") as f:
    json.dump(results, f, indent=2)
'''
        return self.run_ida_script(script)

    def find_signatures(self):
        """生成特征码"""
        script = '''
import idc
import json

# 为每个找到的函数生成特征码
results = {"signatures": []}

for func in idautils.Functions():
    name = idc.get_func_name(func)
    if not any(p in name for p in ["Fire", "Update", "Aim", "GetBone", "WorldToScreen"]):
        continue

    # 获取函数前 32 字节
    sig = []
    for i in range(32):
        byte = idc.get_wide_byte(func + i)
        if byte == 0xCC or byte == 0x90:
            sig.append("?")
        else:
            sig.append(f"{{byte:02X}}")

    results["signatures"].append({
        "name": name,
        "offset": func - idaapi.get_imagebase(),
        "signature": " ".join(sig)
    })

with open("/tmp/ida_output.json", "w") as f:
    json.dump(results, f, indent=2)
'''
        return self.run_ida_script(script)

    def run_all(self):
        print("[+] Finding base address...")
        self.find_base_address()

        print("[+] Finding classes and methods...")
        self.results = self.find_class_methods()

        print("[+] Generating signatures...")
        sigs = self.find_signatures()
        if sigs:
            self.results["signatures"] = sigs.get("signatures", [])

        return self.results

def generate_header(results, output_file):
    """生成 C 头文件"""
    with open(output_file, "w") as f:
        f.write("// Auto-generated DFM offsets\n")
        f.write(f"// libil2cpp base: 0x{results.get('base', 0):x}\n\n")

        f.write("#pragma once\n\n")

        # 类偏移
        f.write("// Class Offsets\n")
        for cls in results.get("classes", []):
            f.write(f"#define OFF_{cls['name'].upper().replace('.', '_')} 0x{cls['offset']:x}\n")
            for m in cls.get("methods", []):
                f.write(f"#define OFF_{cls['name'].upper().replace('.', '_')}_{m['name'].upper()} 0x{m['offset']:x}\n")
            for fd in cls.get("fields", []):
                f.write(f"#define OFF_{cls['name'].upper().replace('.', '_')}_{fd['name'].upper()} 0x{fd['offset']:x}\n")
            f.write("\n")

        # 特征码
        f.write("// Signatures\n")
        for sig in results.get("signatures", []):
            f.write(f"#define SIG_{sig['name'].upper()} \"{sig['signature']}\"\n")

def main():
    parser = argparse.ArgumentParser(description="DFM Offset Finder")
    parser.add_argument("--ida", required=True, help="Path to IDA (idat64)")
    parser.add_argument("--binary", required=True, help="Path to libil2cpp.so")
    parser.add_argument("--output", default="dfm_offsets.h", help="Output header file")
    parser.add_argument("--ida32", action="store_true", help="Use 32-bit IDA")
    args = parser.parse_args()

    finder = OffsetFinder(args.ida, args.binary)
    results = finder.run_all()

    if results:
        generate_header(results, args.output)
        print(f"[+] Offsets written to {args.output}")

        # 同时保存 JSON
        with open("dfm_offsets.json", "w") as f:
            json.dump(results, f, indent=2)
        print("[+] Full results written to dfm_offsets.json")
    else:
        print("[-] No results found")

if __name__ == "__main__":
    main()