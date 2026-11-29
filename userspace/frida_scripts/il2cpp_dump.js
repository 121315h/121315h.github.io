// il2cpp_dump.js - 自动导出 DFM 关键类/方法偏移
// 用法: frida -U -f com.tencent.dfm -l il2cpp_dump.js --no-pause

const TARGET_NAMESPACES = [
    "UnityEngine",
    "UnityEngine.UI",
    "Assembly-CSharp",
    "Assembly-CSharp-firstpass"
];

const TARGET_CLASSES = [
    // Unity 核心
    "Camera", "Player", "CharacterController", "Rigidbody", "Transform",
    "GameObject", "Component", "Behaviour", "MonoBehaviour",
    "Input", "Time", "Physics", "RaycastHit", "Vector3", "Quaternion",

    // DFM 业务层 (根据实际情况调整)
    "PlayerController", "WeaponController", "CharacterEntity",
    "GameManager", "EntityManager", "NetworkManager",
    "PlayerMovement", "PlayerShooting", "PlayerHealth",
    "WeaponBase", "GunWeapon", "MeleeWeapon",
    "Projectile", "Bullet", "Hitbox",
    "TeamManager", "MatchManager", "UIManager"
];

const TARGET_METHODS = [
    "Update", "LateUpdate", "FixedUpdate", "OnEnable", "OnDisable",
    "Start", "Awake", "OnDestroy",
    // 移动/射击
    "Move", "Jump", "Sprint", "Crouch", "Prone",
    "Fire", "Shoot", "Aim", "Reload", "SwitchWeapon",
    "GetSpread", "GetRecoil", "SetRecoil", "AddSpread",
    // 伤害/生命
    "TakeDamage", "Heal", "Die", "Revive", "GetHealth", "SetHealth",
    // 视角/相机
    "GetViewAngles", "SetViewAngles", "WorldToScreenPoint",
    "GetCamera", "GetMainCamera",
    // 实体/玩家
    "GetPosition", "SetPosition", "GetRotation", "SetRotation",
    "GetBonePosition", "GetBoneTransform", "GetEyePosition",
    "IsAlive", "IsDead", "GetTeam", "GetPlayerName",
    "GetWeapon", "GetCurrentWeapon", "GetAmmo",
    // 网络
    "SendPacket", "OnPacketReceived", "RpcCall"
];

const IGNORED_CLASSES = [
    "<>", "UnityEngine.", "System.", "Mono.", "Boo.", "IEnumerator",
    "Delegate", "EventHandler", "Attribute", "Exception"
];

function shouldProcessClass(cls) {
    const fullName = cls.namespace + "." + cls.name;

    // 忽略系统类
    if (IGNORED_CLASSES.some(ign => fullName.includes(ign)))
        return false;

    // 匹配目标命名空间
    if (!TARGET_NAMESPACES.some(ns => fullName.startsWith(ns)))
        return false;

    // 匹配目标类名 (部分匹配)
    return TARGET_CLASSES.some(tc =>
        cls.name.includes(tc) || fullName.includes(tc)
    );
}

function shouldProcessMethod(method) {
    return TARGET_METHODS.some(tm =>
        method.name.includes(tm)
    );
}

function dumpIl2Cpp() {
    const base = Module.findBaseAddress("libil2cpp.so");
    if (!base) {
        console.log("[-] libil2cpp.so not found");
        return;
    }
    console.log("[+] libil2cpp.so base:", base);

    let output = "// Auto-generated DFM offsets\n";
    output += "// Generated: " + new Date().toISOString() + "\n";
    output += "// libil2cpp base: " + base + "\n\n";

    let classCount = 0;
    let methodCount = 0;

    try {
        const domain = Il2Cpp.domain;
        const assemblies = domain.assemblies;

        assemblies.forEach(assembly => {
            if (!TARGET_NAMESPACES.some(ns => assembly.name.includes(ns.replace(".", ""))))
                return;

            const image = assembly.image;
            const classes = image.classes;

            classes.forEach(cls => {
                if (!shouldProcessClass(cls))
                    return;

                const methods = cls.methods.filter(m => shouldProcessMethod(m));
                if (methods.length === 0)
                    return;

                classCount++;
                output += `class ${cls.namespace}.${cls.name} {\n`;

                methods.forEach(m => {
                    const ptr = m.virtualAddr || m.methodPointer || m.address;
                    if (ptr) {
                        const offset = ptr.sub(base);
                        output += `    // 0x${offset.toString(16).toUpperCase().padStart(8, '0')}\n`;
                        output += `    ${m.returnType} ${m.name}(${m.parameters.map(p => p.type + " " + p.name).join(", ")});\n`;
                        methodCount++;
                    }
                });

                output += "}\n\n";
            });
        });

        // 导出关键字段偏移
        output += "// Field Offsets\n";
        const importantFields = [
            { class: "UnityEngine.Camera", field: "m_Camera" },
            { class: "UnityEngine.Transform", field: "m_LocalPosition" },
            { class: "UnityEngine.GameObject", field: "m_Components" },
            { class: "Assembly-CSharp.PlayerController", field: "currentWeapon" },
            { class: "Assembly-CSharp.CharacterEntity", field: "health" },
            { class: "Assembly-CSharp.WeaponBase", field: "ammo" }
        ];

        importantFields.forEach(f => {
            try {
                const cls = Il2Cpp.domain.assembly("Assembly-CSharp").image.class(f.class);
                if (cls) {
                    const field = cls.field(f.field);
                    if (field) {
                        output += `${f.class}.${f.field} = 0x${field.offset.toString(16).toUpperCase()}\n`;
                    }
                }
            } catch (e) {}
        });

    } catch (e) {
        console.log("[-] Dump error:", e);
    }

    output += `\n// Total: ${classCount} classes, ${methodCount} methods\n`;

    // 写文件
    const fs = require("fs");
    const outPath = "/sdcard/dfm_offsets.h";
    fs.writeFileSync(outPath, output);
    console.log("[+] Offsets written to", outPath);
    console.log("[+] Classes:", classCount, "Methods:", methodCount);
}

// 自动导出所有类名 (用于寻找新类)
function dumpAllClassNames() {
    const domain = Il2Cpp.domain;
    const assemblies = domain.assemblies;
    let allClasses = [];

    assemblies.forEach(assembly => {
        if (assembly.name.includes("Assembly-CSharp") ||
            assembly.name.includes("UnityEngine")) {
            const classes = assembly.image.classes;
            classes.forEach(cls => {
                allClasses.push(cls.namespace + "." + cls.name);
            });
        }
    });

    const fs = require("fs");
    fs.writeFileSync("/sdcard/dfm_all_classes.txt", allClasses.join("\n"));
    console.log("[+] All class names written to /sdcard/dfm_all_classes.txt");
}

setImmediate(() => {
    // 等待 Il2Cpp 初始化
    setTimeout(() => {
        dumpIl2Cpp();
        dumpAllClassNames();
    }, 5000);
});