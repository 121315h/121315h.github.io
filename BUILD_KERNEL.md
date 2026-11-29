# 内核模块编译指南

## 方案 1：GitHub Actions 自动编译（推荐，零配置）

### 1. 推送代码到 GitHub
```bash
cd /sdcard/dsh/dfm_cheat
git init
git add .
git commit -m "Initial commit"
git remote add origin https://github.com/你的用户名/dfm_cheat.git
git push -u origin main
```

### 2. 触发编译
- 进入 GitHub 仓库 → Actions → Build DFM Kernel Module → Run workflow
- 填入：
  - `kernel_version`: `6.12` (你的手机内核版本)
  - `kernel_source`: 默认即可
- 点击 Run workflow

### 3. 下载产物
- Actions 运行完成后，点击 Artifacts 下载：
  - `kernel_hide_ko_6.12.xxx` → `kernel_hide.ko`
  - `dfm_usertools_aarch64` → 5个用户态工具

---

## 方案 2：本地 Linux 编译（需 x86_64 Linux）

### 1. 准备环境
```bash
# Ubuntu/Debian
sudo apt update && sudo apt install -y \
  build-essential libssl-dev libelf-dev bc bison flex \
  git wget python3 cpio kmod libncurses5-dev \
  gcc-aarch64-linux-gnu

# Arch
sudo pacman -S base-devel linux-headers gcc-aarch64-linux-gnu

# Fedora
sudo dnf install @development-tools kernel-devel gcc-aarch64-linux-gnu
```

### 2. 下载 Android GKI 内核源码
```bash
# 你的手机：6.12.69-android16-6-g5fd39602326e-ab16372235-4k
# 对应 android-6.12 分支
git clone --depth 1 --branch android-6.12 \
  https://android.googlesource.com/kernel/common kernel_src
cd kernel_src
```

### 3. 配置内核
```bash
# GKI 默认配置
make O=out gki_defconfig

# 启用我们需要的选项
cat >> out/.config << 'EOF'
CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
CONFIG_KPROBES=y
CONFIG_FTRACE=y
CONFIG_FTRACE_SYSCALLS=y
CONFIG_KALLSYMS=y
CONFIG_KALLSYMS_ALL=y
CONFIG_LATCH_TREE=y
CONFIG_DEBUG_FS=y
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_VMAP=y
EOF

make O=out olddefconfig
make O=out modules_prepare
```

### 4. 编译 DFM 模块
```bash
# 复制模块源码
mkdir -p out/dfm
cp /path/to/dfm_cheat/kernel/*.c /path/to/dfm_cheat/kernel/*.h out/dfm/

# 编译
make O=out M=out/dfm modules

# 产出
ls out/dfm/kernel_hide.ko
```

### 5. 交叉编译用户态工具
```bash
cd /path/to/dfm_cheat/userspace/memory
aarch64-linux-gnu-gcc -static -O2 -s scanner.c -o dfm_scanner
aarch64-linux-gnu-gcc -static -O2 -s ptr_chain.c -o dfm_ptrs
aarch64-linux-gnu-gcc -static -O2 -s unity_helper.c -o dfm_unity

cd ../overlay
aarch64-linux-gnu-gcc -static -O2 -s esp_overlay.c -o dfm_overlay -lpthread
aarch64-linux-gnu-gcc -static -O2 -s input_inject.c -o dfm_input
```

---

## 方案 3：手机上直接编译（极少设备支持）

```bash
# 前提：手机有 /lib/modules/$(uname -r)/build
# 部分 Pixel/OnePlus 设备有

cd /sdcard/dsh/dfm_cheat/kernel
make KDIR=/lib/modules/$(uname -r)/build

# 用户态工具用 clang
cd ../userspace/memory
clang -static -O2 scanner.c -o dfm_scanner
# ... 其他工具同理
```

---

## 验证编译产物

```bash
# 内核模块
file kernel_hide.ko
# 应显示: ELF 64-bit LSB relocatable, ARM aarch64, version 1 (SYSV), BuildID[sha1]=...

modinfo kernel_hide.ko
# 应显示 license=GPL, author=kernel_hide, 等

# 用户态工具
file dfm_*
# 应显示: ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked
```

---

## 部署到手机

```bash
# 1. 推送内核模块
adb push kernel_hide.ko /data/local/tmp/

# 2. 推送用户态工具
adb push dfm_* /data/local/tmp/

# 3. 推送 Frida 脚本
adb push userspace/frida_scripts/*.js /data/local/tmp/frida/

# 4. 加载模块
adb shell su -c 'insmod /data/local/tmp/kernel_hide.ko enable_kern_rw_stealth=1 enable_ace_protection=1'

# 5. 启动
adb shell su -c '/data/local/tmp/start_dfm.sh'
```

---

## 常见问题

| 问题 | 解决 |
|------|------|
| `modinfo: ERROR: Module version mismatch` | 内核源码版本必须与手机完全一致，检查 `make kernelversion` |
| `Unknown symbol kallsyms_lookup_name` | 内核配置需 `CONFIG_KALLSYMS_ALL=y`，且模块需 GPL 许可 |
| `fatal error: linux/xxx.h: No such file` | `make modules_prepare` 未运行或内核头文件不全 |
| 交叉编译报错 `undefined reference` | 加 `-static` 或安装 `libc6-dev-arm64-cross` |
| GitHub Actions 编译超时 | 在 workflow 中增加 `timeout-minutes: 180` |

---

## 获取精确内核版本

```bash
# 手机上
uname -r
# 输出示例: 6.12.69-android16-6-g5fd39602326e-ab16372235-4k

# 对应分支: android-6.12
# 如果是 6.6.x -> android-6.6
# 如果是 6.1.x -> android-6.1
```