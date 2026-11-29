// input_inject.c - 模拟触摸/按键输入
// 编译: aarch64-linux-gnu-gcc -static -O2 input_inject.c -o dfm_input

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <linux/uinput.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <pthread.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>

#define INPUT_SOCK "/data/local/tmp/dfm_input.sock"
#define MAX_TOUCHES 10

typedef struct {
    int x, y;
    int pressure;
    int touching;
} TouchPoint;

typedef struct {
    int type;  // 0=touch_down, 1=touch_move, 2=touch_up, 3=key_down, 4=key_up
    union {
        TouchPoint touch;
        struct { int code; int value; } key;
    } data;
} InputCmd;

static int g_uinput_fd = -1;
static int g_sock_fd = -1;
static int g_running = 1;
static TouchPoint g_touches[MAX_TOUCHES] = {0};
static pthread_mutex_t g_input_mutex = PTHREAD_MUTEX_INITIALIZER;

int uinput_init() {
    g_uinput_fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (g_uinput_fd < 0) {
        perror("open /dev/uinput");
        return -1;
    }

    // 启用触摸事件
    ioctl(g_uinput_fd, UI_SET_EVBIT, EV_ABS);
    ioctl(g_uinput_fd, UI_SET_EVBIT, EV_KEY);
    ioctl(g_uinput_fd, UI_SET_EVBIT, EV_SYN);

    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_X);
    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_Y);
    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_PRESSURE);
    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_MT_POSITION_X);
    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_MT_POSITION_Y);
    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_MT_PRESSURE);
    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_MT_TRACKING_ID);
    ioctl(g_uinput_fd, UI_SET_ABSBIT, ABS_MT_TOUCH_MAJOR);

    // 常用按键
    int keys[] = { KEY_W, KEY_A, KEY_S, KEY_D, KEY_SPACE, KEY_LEFTSHIFT, KEY_LEFTCTRL,
                   KEY_UP, KEY_DOWN, KEY_LEFT, KEY_RIGHT, KEY_ENTER, KEY_ESC };
    for (int i = 0; i < sizeof(keys)/sizeof(int); i++) {
        ioctl(g_uinput_fd, UI_SET_KEYBIT, keys[i]);
    }

    struct uinput_setup setup = {0};
    setup.id.bustype = BUS_VIRTUAL;
    setup.id.vendor = 0x1234;
    setup.id.product = 0x5678;
    strcpy(setup.name, "DFM Virtual Input");

    if (ioctl(g_uinput_fd, UI_DEV_SETUP, &setup) < 0) {
        perror("UI_DEV_SETUP");
        close(g_uinput_fd);
        return -1;
    }

    if (ioctl(g_uinput_fd, UI_DEV_CREATE) < 0) {
        perror("UI_DEV_CREATE");
        close(g_uinput_fd);
        return -1;
    }

    printf("[+] uinput device created\n");
    return 0;
}

void uinput_cleanup() {
    if (g_uinput_fd >= 0) {
        ioctl(g_uinput_fd, UI_DEV_DESTROY);
        close(g_uinput_fd);
    }
}

void emit_abs(int code, int value) {
    struct input_event ev = {0};
    ev.type = EV_ABS;
    ev.code = code;
    ev.value = value;
    write(g_uinput_fd, &ev, sizeof(ev));
}

void emit_key(int code, int value) {
    struct input_event ev = {0};
    ev.type = EV_KEY;
    ev.code = code;
    ev.value = value;
    write(g_uinput_fd, &ev, sizeof(ev));
}

void emit_sync() {
    struct input_event ev = {0};
    ev.type = EV_SYN;
    ev.code = SYN_REPORT;
    ev.value = 0;
    write(g_uinput_fd, &ev, sizeof(ev));
}

// 单点触摸 (兼容旧版)
void touch_down(int x, int y, int pressure) {
    pthread_mutex_lock(&g_input_mutex);
    emit_abs(ABS_X, x);
    emit_abs(ABS_Y, y);
    emit_abs(ABS_PRESSURE, pressure);
    emit_key(BTN_TOUCH, 1);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

void touch_move(int x, int y, int pressure) {
    pthread_mutex_lock(&g_input_mutex);
    emit_abs(ABS_X, x);
    emit_abs(ABS_Y, y);
    emit_abs(ABS_PRESSURE, pressure);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

void touch_up() {
    pthread_mutex_lock(&g_input_mutex);
    emit_key(BTN_TOUCH, 0);
    emit_abs(ABS_PRESSURE, 0);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

// 多点触摸 (Android 标准)
void mt_touch_down(int slot, int tracking_id, int x, int y, int pressure) {
    pthread_mutex_lock(&g_input_mutex);
    emit_abs(ABS_MT_SLOT, slot);
    emit_abs(ABS_MT_TRACKING_ID, tracking_id);
    emit_abs(ABS_MT_POSITION_X, x);
    emit_abs(ABS_MT_POSITION_Y, y);
    emit_abs(ABS_MT_PRESSURE, pressure);
    emit_abs(ABS_MT_TOUCH_MAJOR, 10);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

void mt_touch_move(int slot, int x, int y, int pressure) {
    pthread_mutex_lock(&g_input_mutex);
    emit_abs(ABS_MT_SLOT, slot);
    emit_abs(ABS_MT_POSITION_X, x);
    emit_abs(ABS_MT_POSITION_Y, y);
    emit_abs(ABS_MT_PRESSURE, pressure);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

void mt_touch_up(int slot) {
    pthread_mutex_lock(&g_input_mutex);
    emit_abs(ABS_MT_SLOT, slot);
    emit_abs(ABS_MT_TRACKING_ID, -1);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

void key_press(int code) {
    pthread_mutex_lock(&g_input_mutex);
    emit_key(code, 1);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

void key_release(int code) {
    pthread_mutex_lock(&g_input_mutex);
    emit_key(code, 0);
    emit_sync();
    pthread_mutex_unlock(&g_input_mutex);
}

void key_tap(int code) {
    key_press(code);
    usleep(10000);
    key_release(code);
}

// IPC 处理
void *ipc_thread(void *arg) {
    g_sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, INPUT_SOCK);

    unlink(addr.sun_path);
    bind(g_sock_fd, (struct sockaddr *)&addr, sizeof(addr));
    listen(g_sock_fd, 5);

    printf("[+] Input IPC listening on %s\n", INPUT_SOCK);

    while (g_running) {
        int client = accept(g_sock_fd, NULL, NULL);
        if (client < 0) continue;

        InputCmd cmd;
        while (read(client, &cmd, sizeof(cmd)) == sizeof(cmd)) {
            switch (cmd.type) {
                case 0:  // touch_down (单点)
                    touch_down(cmd.data.touch.x, cmd.data.touch.y, cmd.data.touch.pressure);
                    break;
                case 1:  // touch_move
                    touch_move(cmd.data.touch.x, cmd.data.touch.y, cmd.data.touch.pressure);
                    break;
                case 2:  // touch_up
                    touch_up();
                    break;
                case 3:  // key_down
                    key_press(cmd.data.key.code);
                    break;
                case 4:  // key_up
                    key_release(cmd.data.key.code);
                    break;
                case 5:  // mt_touch_down
                    mt_touch_down(0, 1, cmd.data.touch.x, cmd.data.touch.y, cmd.data.touch.pressure);
                    break;
                case 6:  // mt_touch_move
                    mt_touch_move(0, cmd.data.touch.x, cmd.data.touch.y, cmd.data.touch.pressure);
                    break;
                case 7:  // mt_touch_up
                    mt_touch_up(0);
                    break;
                case 8:  // smooth_move (自瞄用)
                    // 这里可以插入平滑插值
                    touch_move(cmd.data.touch.x, cmd.data.touch.y, cmd.data.touch.pressure);
                    break;
            }
        }
        close(client);
    }
    return NULL;
}

// 平滑移动 (用于自瞄)
void smooth_move_to(int target_x, int target_y, int duration_ms) {
    // 获取当前位置 (需要从触摸屏读取，这里简化)
    int start_x = 0, start_y = 0;
    int steps = duration_ms / 16;  // 60 FPS

    for (int i = 1; i <= steps; i++) {
        float t = (float)i / steps;
        // 缓动函数
        t = t * t * (3 - 2 * t);  // smoothstep

        int x = start_x + (target_x - start_x) * t;
        int y = start_y + (target_y - start_y) * t;

        touch_move(x, y, 100);
        usleep(16666);
    }
}

// 简单的自瞄辅助移动
void aim_assist_move(int delta_x, int delta_y, float smooth) {
    // 相对移动
    touch_move(delta_x, delta_y, 100);
}

int main() {
    printf("[+] DFM Input Injector starting...\n");

    if (uinput_init() < 0) {
        return -1;
    }

    pthread_t ipc_tid;
    pthread_create(&ipc_tid, NULL, ipc_thread, NULL);

    printf("[+] Input injector running. Connect to %s\n", INPUT_SOCK);
    printf("[+] Commands: touch_down/move/up, key_down/up, mt_touch_*\n");

    // 测试
    sleep(1);
    printf("[+] Test: tap at center\n");
    touch_down(960, 540, 100);
    usleep(100000);
    touch_up();

    // 等待
    pause();

    g_running = 0;
    pthread_join(ipc_tid, NULL);
    uinput_cleanup();
    return 0;
}