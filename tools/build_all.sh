#!/bin/bash
# build_all.sh - DFM 外挂全工程一键编译部署
# 用法: ./build_all.sh [target_ip] [kernel_dir]

set -e

# 配置
TARGET_IP="${1:-192.168.1.100}"
KERNEL_DIR="${2:-/lib/modules/$(uname -r)/build}"
CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}"
ANDROID_NDK="${ANDROID_NDK:-/opt/android-ndk}"
FRIDA_VERSION="16.0.0"

# 颜色
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[+]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }
log_err() { echo -e "${RED}[-]${NC} $1"; }

# 检查依赖
check_deps() {
    log_info "Checking dependencies..."
    for cmd in ${CROSS_COMPILE}gcc adb python3; do
        if ! command -v $cmd &> /dev/null; then
            log_err "$cmd not found"
            exit 1
        fi
    done

    if [ ! -d "$KERNEL_DIR" ]; then
        log_err "Kernel headers not found at $KERNEL_DIR"
        exit 1
    fi

    log_info "Dependencies OK"
}

# 编译内核模块
build_kernel() {
    log_info "Building kernel module..."
    cd ../kernel
    make clean
    make KDIR="$KERNEL_DIR" CROSS_COMPILE="$CROSS_COMPILE" -j$(nproc)

    if [ ! -f kernel_hide.ko ]; then
        log_err "Kernel module build failed"
        exit 1
    fi

    # 签名 (如果需要)
    if [ -f "$KERNEL_DIR/scripts/sign-file" ] && [ -f "$KERNEL_DIR/certs/signing_key.pem" ]; then
        log_info "Signing kernel module..."
        "$KERNEL_DIR/scripts/sign-file" sha256 \
            "$KERNEL_DIR/certs/signing_key.pem" \
            "$KERNEL_DIR/certs/signing_key.x509" \
            kernel_hide.ko
    fi

    log_info "Kernel module built: kernel_hide.ko"
}

# 编译用户态工具
build_userspace() {
    log_info "Building userspace tools..."

    cd ../userspace/memory
    ${CROSS_COMPILE}gcc -static -O2 -s scanner.c -o dfm_scanner
    ${CROSS_COMPILE}gcc -static -O2 -s ptr_chain.c -o dfm_ptrs
    ${CROSS_COMPILE}gcc -static -O2 -s unity_helper.c -o dfm_unity
    log_info "Memory tools built"

    cd ../overlay
    # Framebuffer 版本 (通用)
    ${CROSS_COMPILE}gcc -static -O2 -s esp_overlay.c -o dfm_overlay_fb -lpthread
    # Android SurfaceFlinger 版本 (需 NDK)
    if [ -d "$ANDROID_NDK" ]; then
        $ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang \
            -O2 -s esp_overlay.c -o dfm_overlay_sf \
            -lEGL -lGLESv2 -lui -lgui -lbinder -landroid -llog -lpthread
        log_info "SurfaceFlinger overlay built"
    fi
    ${CROSS_COMPILE}gcc -static -O2 -s input_inject.c -o dfm_input
    log_info "Overlay & Input tools built"
}

# 推送到设备
deploy() {
    log_info "Deploying to $TARGET_IP..."

    adb connect "$TARGET_IP" || true

    # 推送内核模块
    adb push ../kernel/kernel_hide.ko /data/local/tmp/
    adb shell "su -c 'chmod 644 /data/local/tmp/kernel_hide.ko'"

    # 推送用户态工具
    adb push ../userspace/memory/dfm_scanner /data/local/tmp/
    adb push ../userspace/memory/dfm_ptrs /data/local/tmp/
    adb push ../userspace/memory/dfm_unity /data/local/tmp/
    adb push ../userspace/overlay/dfm_overlay_fb /data/local/tmp/dfm_overlay
    adb push ../userspace/overlay/dfm_input /data/local/tmp/
    [ -f ../userspace/overlay/dfm_overlay_sf ] && adb push ../userspace/overlay/dfm_overlay_sf /data/local/tmp/dfm_overlay

    # 推送 Frida 脚本
    adb shell "su -c 'mkdir -p /data/local/tmp/frida'"
    adb push ../userspace/frida_scripts/*.js /data/local/tmp/frida/

    # 推送启动脚本
    cat > /tmp/start_dfm.sh << 'EOF'
#!/system/bin/sh
# DFM 一键启动脚本

echo "[+] Loading kernel module..."
insmod /data/local/tmp/kernel_hide.ko enable_kern_rw_stealth=1 enable_ace_protection=1 dfm_target_comm=dfm dfm_target_pkg=com.tencent.dfm

echo "[+] Starting overlay..."
/data/local/tmp/dfm_overlay &

echo "[+] Starting input injector..."
/data/local/tmp/dfm_input &

echo "[+] Injecting Frida..."
frida -U -f com.tencent.dfm \
    -l /data/local/tmp/frida/anti_anti.js \
    -l /data/local/tmp/frida/il2cpp_dump.js \
    -l /data/local/tmp/frida/aimbot.js \
    -l /data/local/tmp/frida/esp.js \
    --no-pause &

echo "[+] All components started"
echo "[+] Connect to overlay: nc -U /data/local/tmp/dfm_overlay.sock"
echo "[+] Connect to input:   nc -U /data/local/tmp/dfm_input.sock"
EOF

    adb push /tmp/start_dfm.sh /data/local/tmp/
    adb shell "chmod +x /data/local/tmp/start_dfm.sh"

    # 设置权限
    adb shell "su -c 'chmod 755 /data/local/tmp/dfm_*'"
    adb shell "su -c 'chmod 755 /data/local/tmp/frida/*.js'"

    log_info "Deployment complete"
}

# 生成启动脚本
generate_launcher() {
    cat > /tmp/launch_dfm.py << 'EOF'
#!/usr/bin/env python3
# launch_dfm.py - 交互式启动器

import subprocess
import sys
import time

TARGET = "192.168.1.100"

def adb(cmd):
    return subprocess.run(["adb", "-s", TARGET] + cmd, capture_output=True, text=True)

def main():
    print("=== DFM Cheat Launcher ===")
    print("1. Load kernel module")
    print("2. Start overlay")
    print("3. Start input injector")
    print("4. Inject Frida (all scripts)")
    print("5. Full auto-start")
    print("6. Stop all")
    print("7. View logs")
    print("0. Exit")

    while True:
        choice = input("\nSelect: ").strip()
        if choice == "1":
            adb(["shell", "su", "-c", "insmod /data/local/tmp/kernel_hide.ko enable_kern_rw_stealth=1 enable_ace_protection=1"])
        elif choice == "2":
            adb(["shell", "su", "-c", "/data/local/tmp/dfm_overlay &"])
        elif choice == "3":
            adb(["shell", "su", "-c", "/data/local/tmp/dfm_input &"])
        elif choice == "4":
            scripts = [
                "/data/local/tmp/frida/anti_anti.js",
                "/data/local/tmp/frida/il2cpp_dump.js",
                "/data/local/tmp/frida/aimbot.js",
                "/data/local/tmp/frida/esp.js"
            ]
            cmd = ["frida", "-U", "-f", "com.tencent.dfm"] + \
                  sum([["-l", s] for s in scripts], []) + \
                  ["--no-pause"]
            subprocess.Popen(cmd)
        elif choice == "5":
            adb(["shell", "su", "-c", "/data/local/tmp/start_dfm.sh"])
        elif choice == "6":
            adb(["shell", "su", "-c", "rmmod kernel_hide; pkill -f dfm_overlay; pkill -f dfm_input; pkill -f frida"])
        elif choice == "7":
            adb(["logcat", "-d", "|", "grep", "-E", "kernel_hide|dfm"])
        elif choice == "0":
            break
        else:
            print("Invalid choice")

if __name__ == "__main__":
    main()
EOF

    chmod +x /tmp/launch_dfm.py
    log_info "Launcher script generated at /tmp/launch_dfm.py"
}

# 主流程
main() {
    echo "========================================"
    echo "  DFM Cheat Framework Builder"
    echo "========================================"
    echo "Target: $TARGET_IP"
    echo "Kernel: $KERNEL_DIR"
    echo "Cross:  $CROSS_COMPILE"
    echo "========================================"

    check_deps
    build_kernel
    build_userspace
    deploy
    generate_launcher

    echo ""
    log_info "Build & Deploy Complete!"
    echo ""
    echo "Next steps on target device:"
    echo "  1. adb shell su -c '/data/local/tmp/start_dfm.sh'"
    echo "  2. Or run: python3 /tmp/launch_dfm.py"
    echo ""
    echo "Manual commands:"
    echo "  insmod /data/local/tmp/kernel_hide.ko"
    echo "  /data/local/tmp/dfm_overlay &"
    echo "  /data/local/tmp/dfm_input &"
    echo "  frida -U -f com.tencent.dfm -l /data/local/tmp/frida/anti_anti.js ..."
}

main "$@"