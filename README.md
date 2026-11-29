# DFM (Delta Force Mobile) Anti-Cheat Evasion Framework

完整的 DFM 外挂框架，针对 **ACE (Anti-Cheat Expert) 内核级反作弊** 设计。

## 架构总览

```
用户态 (Android)
├── Frida 脚本层
│   ├── anti_anti.js      - 绕过 Root/Frida/完整性检测
│   ├── il2cpp_dump.js    - 自动导出 Il2Cpp 偏移
│   ├── aimbot.js         - 自瞄/锁头/压枪逻辑
│   └── esp.js            - 透视/框/骨骼/血条/物品绘制
├── 内存操作层
│   ├── scanner.c         - 特征码/内存扫描
│   ├── ptr_chain.c       - 多级指针链解析
│   └── unity_helper.c    - Unity 对象遍历/字段读写
└── 覆盖/输入层
    ├── esp_overlay.c     - Framebuffer/SurfaceFlinger 绘制
    └── input_inject.c    - uinput 模拟触摸/按键

内核态 (kernel_hide.ko)
├── 7 大基础隐藏技术
│   1. 模块链表脱链 (list_del_init)
│   2. sysfs kobject 摘除 (kobject_del)
│   3. vmap_area 双重移除 (链表 + 红黑树)
│   4. mod_tree (latch tree) 摘除
│   5. /proc/kallsyms 过滤
│   6. do_syslog kprobe 日志清洗
│   7. ftrace 主动对抗 (vmallocinfo/kcore/BPF/tracefs)
├── ACE 专用对抗 (anti_ace.c)
│   - proc_pid_mem/maps 读取过滤
│   - ptrace_attach 拦截
│   - process_vm_readv 拦截
│   - memfd_create 限制
│   - bpf_prog_load 监控
│   - netlink_sendmsg 过滤
│   - security_file_permission 过滤
└── DFM 专用隐蔽内存读写 (dfm_mem.c)
    - 零设备节点 (xattr 标记 fd)
    - 自动范围跟踪 (RB-tree)
    - kcore/vmallocinfo 自动过滤
```

## 目录结构

```
dfm_cheat/
├── kernel/                     # 内核模块
│   ├── main.c, hide_*.c, anti_ace.c, dfm_mem.c
├── userspace/
│   ├── frida_scripts/          # anti_anti.js, il2cpp_dump.js, aimbot.js, esp.js
│   ├── memory/                 # scanner.c, ptr_chain.c, unity_helper.c
│   └── overlay/                # esp_overlay.c, input_inject.c
├── tools/
│   ├── offset_finder.py        # IDA 自动化找偏移
│   ├── sig_maker.py            # 特征码生成/搜索
│   └── build_all.sh            # 一键编译部署
```

## 核心特性

### 1. 零痕迹内核模块
- **无设备节点**: `/dev/`, `/sys/`, `/proc/devices` 均无痕迹
- **全链路隐藏**: lsmod, /proc/modules, /sys/module, /proc/vmallocinfo, /proc/kallsyms, dmesg 全不可见
- **ACE 专用对抗**: 针对 ACE 的 proc/pid/mem/maps, ptrace, process_vm_readv, BPF, netlink 全方位拦截

### 2. 隐蔽内存读写
```c
// 用户态：任意文件 fd 打标即用
int fd = open("/tmp/x", O_RDWR);
setxattr("/proc/self/fd/<fd>", "user.dfm_mem_secret", "dfm_m3m_rw_2024", 16, 0);

// 读取游戏进程内存 (自动解析模块基址)
dfm_mem_read(fd, "dfm", "libil2cpp.so", 0x123456, buf, 128, 1, 0);

// 内核自动记录访问范围，后续 /proc/kcore 和 /proc/vmallocinfo 自动过滤
```

### 3. 自动化偏移维护
- `sig_maker.py`: 预定义关键函数特征码，游戏更新后自动搜索新偏移
- `offset_finder.py`: IDA 脚本自动导出类/方法/字段偏移，生成 C 头文件

## 快速开始

### 1. 编译部署
```bash
cd tools
./build_all.sh 192.168.1.100 /lib/modules/$(uname -r)/build
```

### 2. 启动
```bash
# 设备上执行
adb shell su -c '/data/local/tmp/start_dfm.sh'

# 或交互式
python3 /tmp/launch_dfm.py
```

## 验证判据

| 检查项 | 期望输出 | 验证命令 |
|--------|----------|----------|
| 内核模块加载 | 无报错 | `insmod kernel_hide.ko` 返回 0 |
| 模块隐藏 | lsmod 无输出 | `lsmod \| grep kernel_hide` 退出码 1 |
| /proc/modules 隐藏 | 无 kernel_hide 行 | `cat /proc/modules \| grep kernel_hide` 无输出 |
| sysfs 隐藏 | 目录不存在 | `ls /sys/module/kernel_hide` 返回 No such file |
| vmallocinfo 隐藏 | 无 kernel_hide 内存段 | `cat /proc/vmallocinfo \| grep kernel_hide` 无输出 |
| kallsyms 过滤 | 无 kernel_hide 符号 | `cat /proc/kallsyms \| grep kernel_hide` 无输出 |
| dmesg 过滤 | 无加载日志 | `dmesg \| grep kernel_hide` 无输出 |
| ACE 进程 mem 读取拦截 | 返回 -EIO | 从 ACE 进程读 /proc/dfm/mem 失败 |
| ACE 进程 maps 读取过滤 | 过滤敏感段 | 从 ACE 进程读 /proc/dfm/maps 无 libil2cpp.so |
| ptrace 拦截 | 返回 -EPERM | ACE 进程 ptrace ATTACH dfm 失败 |
| 隐蔽读写无设备节点 | /dev/kernel_read 不存在 | `ls /dev/kernel_read` 返回 No such file |
| 隐蔽读写功能 | 返回内核内存 | `./test_kern_rw_stealth 0xffffffff81000000 128` 显示 hexdump |
| Frida 反检测 | 无检测弹窗 | 游戏启动无 Frida 检测弹窗 |
| il2cpp 偏移导出 | 生成 dfm_offsets.h | `/sdcard/dfm_offsets.h` 存在且含偏移 |
| 自瞄移动 | 注入触摸事件 | 观察游戏视角平滑跟随目标 |
| ESP 绘制 | 覆盖层显示框/骨骼 | 游戏画面叠加实体框/血条/名字 |

## 内核模块参数

| 参数 | 默认 | 说明 |
|------|------|------|
| `hide_on_load=1` | 1 | 加载时自动隐藏 |
| `enable_anti_detect=1` | 1 | 通用主动对抗 |
| `enable_kern_rw_stealth=1` | 1 | 通用隐蔽读写 |
| `enable_ace_protection=1` | 1 | ACE 专用对抗 |
| `dfm_target_comm=dfm` | dfm | 目标进程名 |
| `dfm_target_pkg=com.tencent.dfm` | com.tencent.dfm | 目标包名 |

## 关键对抗 ACE 点位

| ACE 检测向量 | 对抗实现 |
|-------------|---------|
| 内核模块枚举 | 7层隐藏完全不可见 |
| `/proc/pid/mem` 读取 | `proc_pid_mem_read` hook 返回 -EIO |
| `/proc/pid/maps` 读取 | `proc_pid_maps_read` hook 过滤敏感段 |
| `ptrace(PTRACE_ATTACH)` | `ptrace_attach` hook 返回 -EPERM |
| `process_vm_readv` | hook 返回 -EIO |
| `memfd_create` | 限制可疑名称创建 |
| eBPF 程序加载 | `bpf_prog_load` 监控记录 |
| netlink 进程监控 | `netlink_sendmsg` 过滤 |
| 文件权限检查 | `security_file_permission` 过滤 |
| `/proc/kcore` 读取 | 通用 + DFM 范围双重过滤 |
| `/proc/vmallocinfo` | 通用 + DFM 范围双重过滤 |

## 版本更新维护

```bash
# 1. 重新生成特征码
python3 tools/sig_maker.py --binary libil2cpp.so --scan-all

# 2. 自动搜索新偏移
python3 tools/offset_finder.py --ida /path/to/idat64 --binary libil2cpp.so
```

## 编译要求

- **内核**: Linux 6.x (Android GKI 6.1/6.6/6.12)
- **工具链**: `aarch64-linux-gnu-gcc` + Android NDK
- **Frida**: 16.x (设备需安装 frida-server)
- **Root**: Magisk/KernelSU