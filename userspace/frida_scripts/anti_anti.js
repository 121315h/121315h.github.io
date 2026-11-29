// anti_anti.js - 绕过 Frida/Root/完整性检测
// 用法: frida -U -f com.tencent.dfm -l anti_anti.js --no-pause

Java.perform(() => {
    console.log("[+] anti_anti.js loaded");

    // 1. 隐藏 Frida 线程
    const Thread = Java.use("java.lang.Thread");
    const originalGetAllStackTraces = Thread.getAllStackTraces;
    Thread.getAllStackTraces.implementation = function() {
        const traces = originalGetAllStackTraces.call(this);
        const it = traces.keySet().iterator();
        while (it.hasNext()) {
            const t = it.next();
            const name = t.getName();
            if (name.includes("frida") || name.includes("gum") ||
                name.includes("linjector") || name.includes("xposed")) {
                it.remove();
            }
        }
        return traces;
    };

    // 2. 绕过 Root 检测
    const RootPackages = [
        "com.noshufou.android.su",
        "com.noshufou.android.su.elite",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.thirdparty.superuser",
        "com.yellowes.su",
        "com.topjohnwu.magisk",
        "com.koushikdutta.rommanager",
        "com.koushikdutta.rommanager.license",
        "com.dimonvideo.luckypatcher",
        "com.chelpus.lackypatch",
        "com.ramdroid.appquarantine",
        "com.ramdroid.appquarantinepro"
    ];

    const PackageManager = Java.use("android.content.pm.PackageManager");
    const originalGetPackageInfo = PackageManager.getPackageInfo;
    PackageManager.getPackageInfo.implementation = function(pkg, flags) {
        if (RootPackages.includes(pkg)) {
            throw new Java.lang.Exception("Package not found");
        }
        return originalGetPackageInfo.call(this, pkg, flags);
    };

    const originalGetApplicationInfo = PackageManager.getApplicationInfo;
    PackageManager.getApplicationInfo.implementation = function(pkg, flags) {
        if (RootPackages.includes(pkg)) {
            throw new Java.lang.Exception("Package not found");
        }
        return originalGetApplicationInfo.call(this, pkg, flags);
    };

    // 3. 绕过文件存在检测
    const File = Java.use("java.io.File");
    const originalExists = File.exists;
    File.exists.implementation = function() {
        const path = this.getAbsolutePath();
        const suspiciousPaths = [
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/bin/busybox", "/system/xbin/busybox",
            "/data/local/tmp/frida", "/data/local/tmp/linjector",
            "/dev/magisk", "/sbin/magisk",
            "/data/adb/magisk", "/data/adb/ksu"
        ];
        if (suspiciousPaths.includes(path)) {
            return false;
        }
        return originalExists.call(this);
    };

    // 4. 过滤 /proc/self/maps 和 /proc/self/status
    const FileInputStream = Java.use("java.io.FileInputStream");
    const originalFISInit = FileInputStream.$init;
    FileInputStream.$init.overload('java.io.File').implementation = function(file) {
        const path = file.getAbsolutePath();
        if (path.includes("/proc/") && (path.includes("maps") || path.includes("status") ||
            path.includes("mem") || path.includes("cmdline"))) {
            console.log("[+] Blocking access to: " + path);
            const fakeFile = Java.use("java.io.File").$new("/dev/null");
            return originalFISInit.call(this, fakeFile);
        }
        return originalFISInit.call(this, file);
    };

    // 5. 绕过 native 库检测 (frida-agent, linjector 等)
    const System = Java.use("java.lang.System");
    const originalLoadLibrary = System.loadLibrary;
    System.loadLibrary.implementation = function(lib) {
        if (lib.includes("frida") || lib.includes("gum") || lib.includes("linjector")) {
            console.log("[+] Blocking loadLibrary: " + lib);
            return;
        }
        return originalLoadLibrary.call(this, lib);
    };

    // 6. 绕过 SELinux 状态检测
    try {
        const SELinux = Java.use("android.os.SELinux");
        SELinux.getEnforcing.implementation = function() {
            return false;
        };
    } catch (e) {}

    // 7. 绕过模拟器检测
    const Build = Java.use("android.os.Build");
    const originalFingerprint = Build.FINGERPRINT;
    Object.defineProperty(Build, "FINGERPRINT", {
        get: function() {
            return "google/redfin/redfin:14/UQ1A.240105.004/11200000:user/release-keys";
        }
    });

    const BuildProp = Java.use("android.os.SystemProperties");
    const originalGet = BuildProp.get;
    BuildProp.get.overload('java.lang.String').implementation = function(key) {
        if (key.includes("ro.build.fingerprint") ||
            key.includes("ro.bootimage.build.fingerprint") ||
            key.includes("ro.product.model") ||
            key.includes("ro.hardware")) {
            return "redfin";
        }
        return originalGet.call(this, key);
    };

    // 8. 绕过调试器检测
    const Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function() {
        return false;
    };
    Debug.getThreadCpuTimeNanos.implementation = function(tid) {
        return 0;
    };

    // 9. 绕过时间检测 (防止加速/减速检测)
    const SystemClock = Java.use("android.os.SystemClock");
    const originalUptimeMillis = SystemClock.uptimeMillis;
    SystemClock.uptimeMillis.implementation = function() {
        return originalUptimeMillis.call(this);
    };

    // 10. 隐藏 Xposed/EdXposed/Magisk 模块
    try {
        const XposedHelpers = Java.use("de.robv.android.xposed.XposedHelpers");
        XposedHelpers.findClass.implementation = function(className, classLoader) {
            throw new Java.lang.ClassNotFoundException(className);
        };
    } catch (e) {}

    console.log("[+] All anti-anti hooks installed");
});

// Native 层绕过
Interceptor.attach(Module.findExportByName("libc.so", "fopen"), {
    onEnter(args) {
        const path = args[0].readCString();
        if (path.includes("/proc/") && (path.includes("maps") || path.includes("status") ||
            path.includes("mem") || path.includes("cmdline") || path.includes("exe"))) {
            this.blocked = true;
            args[0] = Memory.allocUtf8String("/dev/null");
        }
    }
});

Interceptor.attach(Module.findExportByName("libc.so", "open"), {
    onEnter(args) {
        const path = args[0].readCString();
        const blocked = [
            "/proc/self/maps", "/proc/self/status", "/proc/self/mem",
            "/proc/self/cmdline", "/proc/self/exe", "/proc/self/fd",
            "/sys/kernel/debug", "/sys/module/kernel_hide"
        ];
        if (blocked.some(b => path.includes(b))) {
            this.blocked = true;
            args[0] = Memory.allocUtf8String("/dev/null");
        }
    }
});

Interceptor.attach(Module.findExportByName("libc.so", "readlink"), {
    onEnter(args) {
        const path = args[0].readCString();
        if (path.includes("/proc/self/exe") || path.includes("/proc/") && path.includes("fd/")) {
            this.blocked = true;
            args[1] = Memory.allocUtf8String("/system/bin/app_process");
        }
    }
});

console.log("[+] Native anti-anti hooks installed");