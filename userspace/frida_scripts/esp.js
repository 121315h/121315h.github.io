// esp.js - 透视/绘制 ESP (框、骨骼、血条、物品)
// 用法: frida -U -f com.tencent.dfm -l esp.js --no-pause

const OFFSETS = {
    Entity_GetBonePosition: 0x1234A00,
    CharacterEntity_GetHealth: 0x1234B00,
    CharacterEntity_GetMaxHealth: 0x1234C00,
    CharacterEntity_GetTeam: 0x1234D00,
    CharacterEntity_GetPosition: 0x1234E00,
    CharacterEntity_GetName: 0x1234F00,
    Item_GetName: 0x1235000,
    Item_GetPosition: 0x1235100,
    Item_GetRarity: 0x1235200,
};

let config = {
    enabled: true,
    showBox: true,
    showSkeleton: true,
    showHealth: true,
    showName: true,
    showDistance: true,
    showItems: true,
    itemMinRarity: 2,        // 2=紫, 3=金
    maxDistance: 300,
    boxColor: { r: 0, g: 255, b: 0, a: 255 },
    enemyColor: { r: 255, g: 0, b: 0, a: 255 },
    teamColor: { r: 0, g: 255, b: 255, a: 255 },
    skeletonColor: { r: 255, g: 255, b: 255, a: 200 },
    healthColor: { r: 0, g: 255, b: 0, a: 255 },
    textColor: { r: 255, g: 255, b: 255, a: 255 },
};

let state = {
    libBase: null,
    screenWidth: 1920,
    screenHeight: 1080,
    localPlayer: null,
    camera: null,
    entityList: [],
    itemList: [],
    viewMatrix: null,
    boneMap: {
        "Head": 0, "Neck": 1, "Spine": 2, "Chest": 3,
        "LeftShoulder": 4, "LeftElbow": 5, "LeftHand": 6,
        "RightShoulder": 7, "RightElbow": 8, "RightHand": 9,
        "LeftHip": 10, "LeftKnee": 11, "LeftFoot": 12,
        "RightHip": 13, "RightKnee": 14, "RightFoot": 15,
        "Pelvis": 16
    },
    skeletonConnections: [
        ["Head", "Neck"], ["Neck", "Spine"], ["Spine", "Pelvis"],
        ["Spine", "LeftShoulder"], ["LeftShoulder", "LeftElbow"], ["LeftElbow", "LeftHand"],
        ["Spine", "RightShoulder"], ["RightShoulder", "RightElbow"], ["RightElbow", "RightHand"],
        ["Pelvis", "LeftHip"], ["LeftHip", "LeftKnee"], ["LeftKnee", "LeftFoot"],
        ["Pelvis", "RightHip"], ["RightHip", "RightKnee"], ["RightKnee", "RightFoot"]
    ]
};

function Vec2(x, y) { this.x = x; this.y = y; }
Vec2.prototype.sub = function(v) { return new Vec2(this.x - v.x, this.y - v.y); }
Vec2.prototype.add = function(v) { return new Vec2(this.x + v.x, this.y + v.y); }
Vec2.prototype.mul = function(s) { return new Vec2(this.x * s, this.y * s); }
Vec2.prototype.length = function() { return Math.sqrt(this.x * this.x + this.y * this.y); }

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

function getBonePosition(entity, boneName) {
    try {
        const base = getModuleBase();
        const fn = new NativeFunction(base.add(OFFSETS.Entity_GetBonePosition), 'pointer', ['pointer', 'pointer']);
        const boneStr = Memory.allocUtf8String(boneName);
        const result = fn(entity.handle, boneStr);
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

function getEntityMaxHealth(entity) {
    try {
        return entity.method("GetMaxHealth").invoke();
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

function getEntityName(entity) {
    try {
        return entity.method("GetName").invoke();
    } catch (e) {
        return "Unknown";
    }
}

function getItemName(item) {
    try {
        return item.method("GetName").invoke();
    } catch (e) {
        return "Item";
    }
}

function getItemPosition(item) {
    try {
        return item.method("GetPosition").invoke();
    } catch (e) {
        return new Vec3(0,0,0);
    }
}

function getItemRarity(item) {
    try {
        return item.method("GetRarity").invoke();
    } catch (e) {
        return 0;
    }
}

function isEntityVisible(entity) {
    // 简单可见性检查
    return true;
}

function getEntityScreenBounds(entity) {
    const bones = ["Head", "Pelvis", "LeftFoot", "RightFoot", "LeftHand", "RightHand"];
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    let valid = false;

    bones.forEach(bone => {
        const pos = getBonePosition(entity, bone);
        if (!pos) return;
        const screen = worldToScreen(pos);
        if (!screen) return;
        minX = Math.min(minX, screen.x);
        minY = Math.min(minY, screen.y);
        maxX = Math.max(maxX, screen.x);
        maxY = Math.max(maxY, screen.y);
        valid = true;
    });

    if (!valid) return null;

    const width = maxX - minX;
    const height = maxY - minY;
    const centerX = (minX + maxX) / 2;
    const centerY = (minY + maxY) / 2;

    return { x: centerX - width/2, y: centerY - height/2, width, height, centerX, centerY };
}

function getSkeletonPoints(entity) {
    const points = {};
    Object.keys(state.boneMap).forEach(bone => {
        const pos = getBonePosition(entity, bone);
        if (pos) {
            const screen = worldToScreen(pos);
            if (screen) points[bone] = screen;
        }
    });
    return points;
}

function drawEntity(entity) {
    if (!entity) return;
    try {
        const health = getEntityHealth(entity);
        if (health <= 0) return;

        const maxHealth = getEntityMaxHealth(entity);
        const team = getEntityTeam(entity);
        const pos = getEntityPosition(entity);
        const name = getEntityName(entity);

        const localTeam = state.localPlayer ? state.localPlayer.method("GetTeam").invoke() : -1;
        const isEnemy = team !== localTeam;

        const dist = state.localPlayer ? state.localPlayer.method("GetPosition").invoke().distance(pos) : 0;
        if (dist > config.maxDistance) return;

        const bounds = getEntityScreenBounds(entity);
        if (!bounds) return;

        const color = isEnemy ? config.enemyColor : config.teamColor;

        // 发送绘制指令
        send("esp_draw", {
            type: "entity",
            entity: {
                bounds: bounds,
                health: health,
                maxHealth: maxHealth,
                name: name,
                distance: dist,
                isEnemy: isEnemy,
                color: color,
                showBox: config.showBox,
                showHealth: config.showHealth,
                showName: config.showName,
                showDistance: config.showDistance,
                showSkeleton: config.showSkeleton,
                skeletonPoints: config.showSkeleton ? getSkeletonPoints(entity) : null,
                skeletonConnections: state.skeletonConnections
            }
        });
    } catch (e) {}
}

function drawItem(item) {
    if (!item) return;
    try {
        const name = getItemName(item);
        const pos = getItemPosition(item);
        const rarity = getItemRarity(item);

        if (rarity < config.itemMinRarity) return;

        const dist = state.localPlayer ? state.localPlayer.method("GetPosition").invoke().distance(pos) : 0;
        if (dist > config.maxDistance) return;

        const screen = worldToScreen(pos);
        if (!screen) return;

        const colors = [
            { r: 200, g: 200, b: 200 }, // 白
            { r: 0, g: 255, b: 0 },     // 绿
            { r: 0, g: 150, b: 255 },   // 蓝
            { r: 180, g: 0, b: 255 },   // 紫
            { r: 255, g: 165, b: 0 }    // 金
        ];
        const color = colors[rarity] || colors[0];

        send("esp_draw", {
            type: "item",
            item: {
                x: screen.x,
                y: screen.y,
                name: name,
                distance: dist,
                rarity: rarity,
                color: color
            }
        });
    } catch (e) {}
}

function espLoop() {
    if (!config.enabled) return;

    state.localPlayer = getLocalPlayer();
    state.camera = getMainCamera();
    state.entityList = getEntityList();
    state.itemList = getItemList();

    state.entityList.forEach(drawEntity);
    if (config.showItems) {
        state.itemList.forEach(drawItem);
    }
}

function getLocalPlayer() {
    try {
        const domain = Il2Cpp.domain;
        const assembly = domain.assembly("Assembly-CSharp");
        const cls = assembly.image.class("PlayerController");
        return cls.method("get_Instance").invoke();
    } catch (e) {
        return null;
    }
}

function getMainCamera() {
    try {
        const domain = Il2Cpp.domain;
        const assembly = domain.assembly("UnityEngine");
        const cls = assembly.image.class("Camera");
        return cls.method("get_main").invoke();
    } catch (e) {
        return null;
    }
}

function getEntityList() {
    try {
        const domain = Il2Cpp.domain;
        const assembly = domain.assembly("Assembly-CSharp");
        const cls = assembly.image.class("EntityManager");
        const instance = cls.method("get_Instance").invoke();
        return instance.method("GetAllEntities").invoke();
    } catch (e) {
        return [];
    }
}

function getItemList() {
    try {
        const domain = Il2Cpp.domain;
        const assembly = domain.assembly("Assembly-CSharp");
        const cls = assembly.image.class("ItemManager");
        const instance = cls.method("get_Instance").invoke();
        return instance.method("GetAllItems").invoke();
    } catch (e) {
        return [];
    }
}

// UI
function createUI() {
    send("ui_create", {
        title: "DFM ESP",
        items: [
            { type: "toggle", key: "enabled", label: "Enable ESP", value: config.enabled },
            { type: "toggle", key: "showBox", label: "Show Box", value: config.showBox },
            { type: "toggle", key: "showSkeleton", label: "Show Skeleton", value: config.showSkeleton },
            { type: "toggle", key: "showHealth", label: "Show Health", value: config.showHealth },
            { type: "toggle", key: "showName", label: "Show Name", value: config.showName },
            { type: "toggle", key: "showDistance", label: "Show Distance", value: config.showDistance },
            { type: "toggle", key: "showItems", label: "Show Items", value: config.showItems },
            { type: "slider", key: "itemMinRarity", label: "Min Item Rarity", min: 0, max: 4, value: config.itemMinRarity },
            { type: "slider", key: "maxDistance", label: "Max Distance", min: 50, max: 500, value: config.maxDistance },
            { type: "color", key: "enemyColor", label: "Enemy Color", value: config.enemyColor },
            { type: "color", key: "teamColor", label: "Team Color", value: config.teamColor },
        ]
    });
}

function onConfigChange(key, value) {
    config[key] = value;
}

setImmediate(() => {
    createUI();
    setInterval(espLoop, 16); // ~60 FPS
});

rpc.exports = {
    setConfig: (key, value) => { config[key] = value; },
    getConfig: () => config,
};