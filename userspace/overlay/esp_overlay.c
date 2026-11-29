// esp_overlay.c - Linux framebuffer / Android SurfaceFlinger 覆盖绘制
// 编译: aarch64-linux-gnu-gcc -static -O2 esp_overlay.c -o dfm_overlay -lEGL -lGLESv2 -lui -lgui -lbinder

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <linux/fb.h>
#include <pthread.h>
#include <math.h>
#include <errno.h>

#ifdef __ANDROID__
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <gui/SurfaceComposerClient.h>
#include <gui/Surface.h>
#include <ui/GraphicBuffer.h>
#include <binder/IPCThreadState.h>
using namespace android;
#endif

#define MAX_ENTITIES 256
#define MAX_ITEMS 128
#define MAX_LINES 512

typedef struct {
    float x, y;
} Vec2;

typedef struct {
    float r, g, b, a;
} Color;

typedef struct {
    float x, y, w, h;
    Color color;
    int thickness;
} Box;

typedef struct {
    Vec2 start, end;
    Color color;
    int thickness;
} Line;

typedef struct {
    Vec2 pos;
    char text[64];
    Color color;
    float size;
} Text;

typedef struct {
    Vec2 points[32];
    int count;
    Color color;
    int thickness;
} Skeleton;

typedef struct {
    Box boxes[MAX_ENTITIES];
    int box_count;
    Line lines[MAX_LINES];
    int line_count;
    Text texts[MAX_ENTITIES];
    int text_count;
    Skeleton skeletons[MAX_ENTITIES];
    int skeleton_count;
    Color crosshair_color;
    int crosshair_size;
    int crosshair_gap;
    int show_crosshair;
} DrawList;

static DrawList g_draw_list = {0};
static pthread_mutex_t g_draw_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_running = 1;
static int g_fb_fd = -1;
static struct fb_var_screeninfo g_vinfo;
static struct fb_fix_screeninfo g_finfo;
static void *g_fbp = NULL;
static int g_screen_w = 1920, g_screen_h = 1080;

#ifdef __ANDROID__
static sp<SurfaceComposerClient> g_client;
static sp<SurfaceControl> g_control;
static sp<Surface> g_surface;
static EGLDisplay g_egl_display = EGL_NO_DISPLAY;
static EGLSurface g_egl_surface = EGL_NO_SURFACE;
static EGLContext g_egl_context = EGL_NO_CONTEXT;
#endif

void draw_list_clear() {
    pthread_mutex_lock(&g_draw_mutex);
    g_draw_list.box_count = 0;
    g_draw_list.line_count = 0;
    g_draw_list.text_count = 0;
    g_draw_list.skeleton_count = 0;
    pthread_mutex_unlock(&g_draw_mutex);
}

void draw_box(float x, float y, float w, float h, Color color, int thickness) {
    pthread_mutex_lock(&g_draw_mutex);
    if (g_draw_list.box_count < MAX_ENTITIES) {
        g_draw_list.boxes[g_draw_list.box_count++] = (Box){{x, y, w, h}, color, thickness};
    }
    pthread_mutex_unlock(&g_draw_mutex);
}

void draw_line(float x1, float y1, float x2, float y2, Color color, int thickness) {
    pthread_mutex_lock(&g_draw_mutex);
    if (g_draw_list.line_count < MAX_LINES) {
        g_draw_list.lines[g_draw_list.line_count++] = (Line){{x1, y1}, {x2, y2}, color, thickness};
    }
    pthread_mutex_unlock(&g_draw_mutex);
}

void draw_text(float x, float y, const char *text, Color color, float size) {
    pthread_mutex_lock(&g_draw_mutex);
    if (g_draw_list.text_count < MAX_ENTITIES) {
        Text *t = &g_draw_list.texts[g_draw_list.text_count++];
        t->pos = (Vec2){x, y};
        t->color = color;
        t->size = size;
        strncpy(t->text, text, sizeof(t->text) - 1);
    }
    pthread_mutex_unlock(&g_draw_mutex);
}

void draw_skeleton(Vec2 *points, int count, Color color, int thickness) {
    pthread_mutex_lock(&g_draw_mutex);
    if (g_draw_list.skeleton_count < MAX_ENTITIES && count <= 32) {
        Skeleton *s = &g_draw_list.skeletons[g_draw_list.skeleton_count++];
        s->count = count;
        s->color = color;
        s->thickness = thickness;
        memcpy(s->points, points, count * sizeof(Vec2));
    }
    pthread_mutex_unlock(&g_draw_mutex);
}

void set_crosshair(int enable, int size, int gap, Color color) {
    g_draw_list.show_crosshair = enable;
    g_draw_list.crosshair_size = size;
    g_draw_list.crosshair_gap = gap;
    g_draw_list.crosshair_color = color;
}

// Framebuffer 绘制基础
void fb_put_pixel(int x, int y, Color c) {
    if (x < 0 || x >= g_screen_w || y < 0 || y >= g_screen_h) return;
    long location = (x + g_vinfo.xoffset) * (g_vinfo.bits_per_pixel / 8) +
                    (y + g_vinfo.yoffset) * g_finfo.line_length;
    if (g_vinfo.bits_per_pixel == 32) {
        uint32_t *ptr = (uint32_t *)(g_fbp + location);
        *ptr = ((uint32_t)(c.a * 255) << 24) |
               ((uint32_t)(c.r * 255) << 16) |
               ((uint32_t)(c.g * 255) << 8) |
               ((uint32_t)(c.b * 255));
    } else if (g_vinfo.bits_per_pixel == 16) {
        uint16_t *ptr = (uint16_t *)(g_fbp + location);
        *ptr = ((uint16_t)(c.r * 31) << 11) |
               ((uint16_t)(c.g * 63) << 5) |
               ((uint16_t)(c.b * 31));
    }
}

void fb_draw_line(int x1, int y1, int x2, int y2, Color c, int thickness) {
    int dx = abs(x2 - x1), sx = x1 < x2 ? 1 : -1;
    int dy = -abs(y2 - y1), sy = y1 < y2 ? 1 : -1;
    int err = dx + dy, e2;

    for (int t = 0; t < thickness; t++) {
        int cx = x1, cy = y1;
        while (1) {
            fb_put_pixel(cx + t, cy, c);
            if (cx == x2 && cy == y2) break;
            e2 = 2 * err;
            if (e2 >= dy) { err += dy; cx += sx; }
            if (e2 <= dx) { err += dx; cy += sy; }
        }
    }
}

void fb_draw_rect(int x, int y, int w, int h, Color c, int thickness) {
    fb_draw_line(x, y, x + w, y, c, thickness);
    fb_draw_line(x, y, x, y + h, c, thickness);
    fb_draw_line(x + w, y, x + w, y + h, c, thickness);
    fb_draw_line(x, y + h, x + w, y + h, c, thickness);
}

void fb_render_frame() {
    pthread_mutex_lock(&g_draw_mutex);

    // 绘制 Box
    for (int i = 0; i < g_draw_list.box_count; i++) {
        Box *b = &g_draw_list.boxes[i];
        fb_draw_rect((int)b->x, (int)b->y, (int)b->w, (int)b->h, b->color, b->thickness);
    }

    // 绘制 Line
    for (int i = 0; i < g_draw_list.line_count; i++) {
        Line *l = &g_draw_list.lines[i];
        fb_draw_line((int)l->start.x, (int)l->start.y, (int)l->end.x, (int)l->end.y, l->color, l->thickness);
    }

    // 绘制 Skeleton
    for (int i = 0; i < g_draw_list.skeleton_count; i++) {
        Skeleton *s = &g_draw_list.skeletons[i];
        for (int j = 0; j < s->count - 1; j++) {
            fb_draw_line((int)s->points[j].x, (int)s->points[j].y,
                         (int)s->points[j+1].x, (int)s->points[j+1].y,
                         s->color, s->thickness);
        }
    }

    // 绘制 Crosshair
    if (g_draw_list.show_crosshair) {
        int cx = g_screen_w / 2, cy = g_screen_h / 2;
        int s = g_draw_list.crosshair_size;
        int g = g_draw_list.crosshair_gap;
        fb_draw_line(cx - s, cy, cx - g, cy, g_draw_list.crosshair_color, 2);
        fb_draw_line(cx + g, cy, cx + s, cy, g_draw_list.crosshair_color, 2);
        fb_draw_line(cx, cy - s, cx, cy - g, g_draw_list.crosshair_color, 2);
        fb_draw_line(cx, cy + g, cx, cy + s, g_draw_list.crosshair_color, 2);
    }

    // 文本需要字体渲染，这里简化
    // 实际应用 FreeType 或 Android Canvas

    pthread_mutex_unlock(&g_draw_mutex);
}

// Framebuffer 初始化
int fb_init() {
    g_fb_fd = open("/dev/graphics/fb0", O_RDWR);
    if (g_fb_fd < 0) {
        g_fb_fd = open("/dev/fb0", O_RDWR);
    }
    if (g_fb_fd < 0) {
        perror("open framebuffer");
        return -1;
    }

    if (ioctl(g_fb_fd, FBIOGET_VSCREENINFO, &g_vinfo) < 0) {
        perror("FBIOGET_VSCREENINFO");
        close(g_fb_fd);
        return -1;
    }

    if (ioctl(g_fb_fd, FBIOGET_FSCREENINFO, &g_finfo) < 0) {
        perror("FBIOGET_FSCREENINFO");
        close(g_fb_fd);
        return -1;
    }

    g_screen_w = g_vinfo.xres;
    g_screen_h = g_vinfo.yres;

    size_t screensize = g_vinfo.yres_virtual * g_finfo.line_length;
    g_fbp = mmap(0, screensize, PROT_READ | PROT_WRITE, MAP_SHARED, g_fb_fd, 0);
    if (g_fbp == MAP_FAILED) {
        perror("mmap framebuffer");
        close(g_fb_fd);
        return -1;
    }

    printf("[+] Framebuffer: %dx%d, %dbpp, line_length=%d\n",
           g_screen_w, g_screen_h, g_vinfo.bits_per_pixel, g_finfo.line_length);
    return 0;
}

void fb_cleanup() {
    if (g_fbp) munmap(g_fbp, g_vinfo.yres_virtual * g_finfo.line_length);
    if (g_fb_fd >= 0) close(g_fb_fd);
}

#ifdef __ANDROID__
// Android SurfaceFlinger 方式 (更推荐，支持透明覆盖)
int sf_init() {
    g_client = new SurfaceComposerClient();
    if (g_client->initCheck() != NO_ERROR) {
        printf("[-] SurfaceComposerClient init failed\n");
        return -1;
    }

    g_control = g_client->createSurface(
        String8("DFM_Overlay"),
        g_screen_w, g_screen_h,
        PIXEL_FORMAT_RGBA_8888,
        0
    );

    if (g_control == NULL) {
        printf("[-] createSurface failed\n");
        return -1;
    }

    g_control->setLayer(INT_MAX - 1);  // 最高层
    g_control->show();

    g_surface = g_control->getSurface();
    if (g_surface == NULL) return -1;

    // EGL 初始化
    g_egl_display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    eglInitialize(g_egl_display, NULL, NULL);

    EGLConfig config;
    EGLint num_config;
    EGLint attribs[] = {
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_DEPTH_SIZE, 16, EGL_STENCIL_SIZE, 8,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
        EGL_NONE
    };
    eglChooseConfig(g_egl_display, attribs, &config, 1, &num_config);

    g_egl_context = eglCreateContext(g_egl_display, config, EGL_NO_CONTEXT, NULL);
    g_egl_surface = eglCreateWindowSurface(g_egl_display, config, g_surface.get(), NULL);

    eglMakeCurrent(g_egl_display, g_egl_surface, g_egl_surface, g_egl_context);

    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDisable(GL_DEPTH_TEST);

    printf("[+] SurfaceFlinger overlay initialized\n");
    return 0;
}

void sf_render_frame() {
    if (g_egl_display == EGL_NO_DISPLAY) return;

    glViewport(0, 0, g_screen_w, g_screen_h);
    glClearColor(0, 0, 0, 0);
    glClear(GL_COLOR_BUFFER_BIT);

    pthread_mutex_lock(&g_draw_mutex);

    // 这里需要实际的 OpenGL ES 2.0 绘制代码
    // 绘制 Box, Line, Skeleton, Text
    // 使用顶点着色器 + 片段着色器

    pthread_mutex_unlock(&g_draw_mutex);

    eglSwapBuffers(g_egl_display, g_egl_surface);
}

void sf_cleanup() {
    if (g_egl_surface != EGL_NO_SURFACE) eglDestroySurface(g_egl_display, g_egl_surface);
    if (g_egl_context != EGL_NO_CONTEXT) eglDestroyContext(g_egl_display, g_egl_context);
    if (g_egl_display != EGL_NO_DISPLAY) eglTerminate(g_egl_display);
}
#endif

// 通用渲染循环
void *render_thread(void *arg) {
    while (g_running) {
        #ifdef __ANDROID__
        sf_render_frame();
        #else
        fb_render_frame();
        #endif
        usleep(16666);  // ~60 FPS
    }
    return NULL;
}

// IPC 接收绘制指令 (从 Frida 发送)
typedef struct {
    int type;  // 0=box, 1=line, 2=text, 3=skeleton, 4=clear, 5=crosshair
    union {
        Box box;
        Line line;
        Text text;
        Skeleton skeleton;
        struct { int enable, size, gap; Color color; } crosshair;
    } data;
} DrawCmd;

void *ipc_thread(void *arg) {
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, "/data/local/tmp/dfm_overlay.sock");

    unlink(addr.sun_path);
    bind(sock, (struct sockaddr *)&addr, sizeof(addr));
    listen(sock, 5);

    while (g_running) {
        int client = accept(sock, NULL, NULL);
        if (client < 0) continue;

        DrawCmd cmd;
        while (read(client, &cmd, sizeof(cmd)) == sizeof(cmd)) {
            switch (cmd.type) {
                case 0: draw_box(cmd.data.box.x, cmd.data.box.y, cmd.data.box.w, cmd.data.box.h, cmd.data.box.color, cmd.data.box.thickness); break;
                case 1: draw_line(cmd.data.line.start.x, cmd.data.line.start.y, cmd.data.line.end.x, cmd.data.line.end.y, cmd.data.line.color, cmd.data.line.thickness); break;
                case 2: draw_text(cmd.data.text.pos.x, cmd.data.text.pos.y, cmd.data.text.text, cmd.data.text.color, cmd.data.text.size); break;
                case 3: draw_skeleton(cmd.data.skeleton.points, cmd.data.skeleton.count, cmd.data.skeleton.color, cmd.data.skeleton.thickness); break;
                case 4: draw_list_clear(); break;
                case 5: set_crosshair(cmd.data.crosshair.enable, cmd.data.crosshair.size, cmd.data.crosshair.gap, cmd.data.crosshair.color); break;
            }
        }
        close(client);
    }
    return NULL;
}

int main() {
    printf("[+] DFM Overlay starting...\n");

    if (fb_init() < 0) {
        printf("[-] Framebuffer init failed, trying SurfaceFlinger...\n");
        #ifdef __ANDROID__
        if (sf_init() < 0) return -1;
        #else
        return -1;
        #endif
    }

    pthread_t render_tid, ipc_tid;
    pthread_create(&render_tid, NULL, render_thread, NULL);
    pthread_create(&ipc_tid, NULL, ipc_thread, NULL);

    printf("[+] Overlay running. Connect to /data/local/tmp/dfm_overlay.sock\n");
    printf("[+] Screen: %dx%d\n", g_screen_w, g_screen_h);

    // 等待信号
    pause();

    g_running = 0;
    pthread_join(render_tid, NULL);
    pthread_join(ipc_tid, NULL);

    fb_cleanup();
    #ifdef __ANDROID__
    sf_cleanup();
    #endif

    return 0;
}