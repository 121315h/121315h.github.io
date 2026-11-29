// aimbot.js - 自瞄/锁头逻辑
// 用法: frida -U -f com.tencent.dfm -l aimbot.js --no-pause

const OFFSETS = {
    // 由 il2cpp_dump.js 生成，示例值
    PlayerController_Update: 0x1234560,
    WeaponController_Fire: 0x1234780,
    Camera_WorldToScreenPoint: 0x1234900,
    Entity_GetBonePosition: 0x1234A00,
    CharacterEntity_GetHealth: 0x1234B00,
    CharacterEntity_GetTeam: 0x1234C00,
    CharacterEntity_GetPosition: 0x1234D00,
    WeaponBase_GetSpread: 0x1234E00,
    WeaponBase_GetRecoil: 0x1234F00,
};

let config = {
    enabled: true,
    fov: 120,              // 自瞄视野角度
    smooth: 0.8,           // 平滑系数
    bone: "Head",          // 瞄准部位: Head/Neck/Chest
    ignoreTeam: true,      // 忽略队友
    visibilityCheck: true, // 可见性检查
    maxDistance: 300,      // 最大距离
    rcsEnabled: true,      // 压枪
    rcsStrength: 0.7,
};

let state = {
    libBase: null,
    screenWidth: 1920,
    screenHeight: 1080,
    localPlayer: null,
    camera: null,
    entityList: [],
    viewMatrix: null,
};

function Vec2(x, y) { this.x = x; this.y = y; }
Vec2.prototype.sub = function(v) { return new Vec2(this.x - v.x, this.y - v.y); }
Vec2.prototype.add = function(v) { return new Vec2(this.x + v.x, this.y + v.y); }
Vec2.prototype.mul = function(s) { return new Vec2(this.x * s, this.y * s); }
Vec2.prototype.length = function() { return Math.sqrt(this.x * this.x + this.y * this.y); }
Vec2.prototype.normalize = function() { const l = this.length(); return l > 0 ? this.mul(1/l) : new Vec2(0,0); }

function Vec3(x, y, z) { this.x = x; this.y = y; this.z = z; }
Vec3.prototype.sub = function(v) { return new Vec3(this.x - v.x, this.y - v.y, this.z - v.z); }
Vec3.prototype.add = function(v) { return new Vec3(this.x + v.x, this.y + v.y, this.z + v.z); }
Vec3.prototype.mul = function(s) { return new Vec3(this.x * s, this.y * s, this.z * s); }
Vec3.prototype.dot = function(v) { return this.x*v.x + this.y*v.y + this.z*v.z; }
Vec3.prototype.length = function() { return Math.sqrt(this.dot(this)); }
Vec3.prototype.distance = function(v) { return this.sub(v).length(); }

function Matrix4x4(m) { this.m = m || new Float32Array(16); }
Matrix4x4.prototype.mulVec4 = function(v) {
    const r = new Float32Array(4);
    for (let i = 0; i < 4; i++) {
        r[i] = this.m[i*4+0]*v[0] + this.m[i*4+1]*v[1] + this.m[i*4+2]*v[2] + this.m[i*4+3]*v[3];
    }
    return r;
};

function getModuleBase() {
    if (!state.libBase) {
        state.libBase = Module.findBaseAddress("libil2cpp.so");
        console.log("[+] libil2cpp.so base:", state.libBase);
    }
    return state.libBase;
}

function callMethod(addr, args) {
    const base = getModuleBase();
    const fn = new NativeFunction(base.add(addr), 'pointer', ['pointer', ...args.map(() => 'pointer')]);
    return fn(...args);
}

function getLocalPlayer() {
    try {
        const domain = Il2Cpp.domain;
        const assembly = domain.assembly("Assembly-CSharp");
        if (!assembly) return null;
        const image = assembly.image;
        const cls = image.class("PlayerController");
        if (!cls) return null;
        const instance = cls.method("get_Instance").invoke();
        return instance;
    } catch (e) {
        return null;
    }
}

function getMainCamera() {
    try {
        const domain = Il2Cpp.domain;
        const assembly = domain.assembly("UnityEngine");
        const cls = image.class("Camera");
        return cls.method("get_main").invoke();
    } catch (e) {
        return null;
    }
}

function getViewMatrix() {
    if (!state.camera) return null;
    try {
        const proj = state.camera.method("get_projectionMatrix").invoke();
        const view = state.camera.method("get_worldToCameraMatrix").invoke();
        return proj.method("Multiply").invoke(view);
    } catch (e) {
        return null;
    }
}

function worldToScreen(worldPos) {
    const mvp = getViewMatrix();
    if (!mvp) return null;

    const clip = mvp.mulVec4([worldPos.x, worldPos.y, worldPos.z, 1.0]);
    if (clip[3] < 0.1) return null;

    const ndcX = clip[0] / clip[3];
    const ndcY = clip[1] / clip[3];

    const screenX = (ndcX + 1) * 0.5 * state.screenWidth;
    const screenY = (1 - ndcY) * 0.5 * state.screenHeight;

    return new Vec2(screenX, screenY);
}

function getEntityList() {
    try {
        const domain = Il2Cpp.domain;
        const assembly = domain.assembly("Assembly-CSharp");
        const cls = image.class("EntityManager");
        if (!cls) return [];
        const instance = cls.method("get_Instance").invoke();
        const entities = instance.method("GetAllEntities").invoke();
        return entities;
    } catch (e) {
        return [];
    }
}

function getBonePosition(entity, boneName) {
    try {
        const base = getModuleBase();
        const fn = new NativeFunction(base.add(OFFSETS.Entity_GetBonePosition), 'pointer', ['pointer', 'pointer']);
        const boneStr = Memory.allocUtf8String(boneName);
        const result = fn(entity.handle, boneStr);
        // 解析返回的 Vector3
        return new Vec3(result.readFloat(), result.readFloat(4), result.readFloat(8));
    } catch (e) {
        return null;
    }
}

function getEntityHealth(entity) {
    try {
        return entity.method("GetHealth").invoke();
    } catch (e) {
        return 100;
    }
}

function getEntityTeam(entity) {
    try {
        return entity.method("GetTeam").invoke();
    } catch (e) {
        return -1;
    }
}

function getEntityPosition(entity) {
    try {
        return entity.method("GetPosition").invoke();
    } catch (e) {
        return new Vec3(0,0,0);
    }
}

function isEntityVisible(entity) {
    if (!config.visibilityCheck) return true;
    try {
        const localPos = state.localPlayer.method("GetEyePosition").invoke();
        const targetPos = getBonePosition(entity, config.bone);
        // 简单射线检测
        return true; // 实际需要 Physics.Raycast
    } catch (e) {
        return true;
    }
}

function findBestTarget() {
    if (!state.localPlayer || !state.camera) return null;

    const localTeam = state.localPlayer.method("GetTeam").invoke();
    const localPos = state.localPlayer.method("GetEyePosition").invoke();
    const center = new Vec2(state.screenWidth / 2, state.screenHeight / 2);

    let bestTarget = null;
    let bestFOV = config.fov;

    state.entityList.forEach(entity => {
        if (!entity) return;
        try {
            const health = getEntityHealth(entity);
            if (health <= 0) return;

            if (config.ignoreTeam) {
                const team = getEntityTeam(entity);
                if (team === localTeam) return;
            }

            const dist = localPos.distance(getEntityPosition(entity));
            if (dist > config.maxDistance) return;

            if (!isEntityVisible(entity)) return;

            const bonePos = getBonePosition(entity, config.bone);
            if (!bonePos) return;

            const screenPos = worldToScreen(bonePos);
            if (!screenPos) return;

            const fov = screenPos.sub(center).length();
            if (fov < bestFOV) {
                bestFOV = fov;
                bestTarget = { entity, screenPos, bonePos, distance: dist };
            }
        } catch (e) {}
    });

    return bestTarget;
}

function aimAt(target) {
    if (!target) return;

    const center = new Vec2(state.screenWidth / 2, state.screenHeight / 2);
    const delta = target.screenPos.sub(center);

    // 平滑
    const smoothed = delta.mul(config.smooth);

    // 发送触摸/鼠标移动事件
    send("aim_move", { x: smoothed.x, y: smoothed.y });
}

function recoilControl() {
    if (!config.rcsEnabled || !state.localPlayer) return;
    try {
        const weapon = state.localPlayer.method("GetCurrentWeapon").invoke();
        if (!weapon) return;
        const recoil = weapon.method("GetRecoil").invoke();
        // 反向补偿
        send("recoil_compensate", { x: -recoil.x * config.rcsStrength, y: -recoil.y * config.rcsStrength });
    } catch (e) {}
}

function aimbotLoop() {
    if (!config.enabled) return;

    state.localPlayer = getLocalPlayer();
    state.camera = getMainCamera();
    state.entityList = getEntityList();

    const target = findBestTarget();
    if (target) {
        aimAt(target);
    }

    if (config.rcsEnabled) {
        recoilControl();
    }
}

// UI 控制
function createUI() {
    send("ui_create", {
        title: "DFM Aimbot",
        items: [
            { type: "toggle", key: "enabled", label: "Enable Aimbot", value: config.enabled },
            { type: "slider", key: "fov", label: "FOV", min: 10, max: 360, value: config.fov },
            { type: "slider", key: "smooth", label: "Smooth", min: 0.1, max: 1.0, step: 0.05, value: config.smooth },
            { type: "select", key: "bone", label: "Target Bone", options: ["Head", "Neck", "Chest", "Pelvis"], value: config.bone },
            { type: "toggle", key: "ignoreTeam", label: "Ignore Team", value: config.ignoreTeam },
            { type: "toggle", key: "visibilityCheck", label: "Visibility Check", value: config.visibilityCheck },
            { type: "slider", key: "maxDistance", label: "Max Distance", min: 50, max: 500, value: config.maxDistance },
            { type: "toggle", key: "rcsEnabled", label: "Recoil Control", value: config.rcsEnabled },
            { type: "slider", key: "rcsStrength", label: "RCS Strength", min: 0.1, max: 1.0, step: 0.05, value: config.rcsStrength },
        ]
    });
}

function onConfigChange(key, value) {
    config[key] = value;
    console.log("[+] Config:", key, "=", value);
}

// 启动
setImmediate(() => {
    createUI();
    setInterval(aimbotLoop, 16); // ~60 FPS
});

rpc.exports = {
    setConfig: (key, value) => { config[key] = value; },
    getConfig: () => config,
    getState: () => state,
};