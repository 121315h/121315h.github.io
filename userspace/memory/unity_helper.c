// unity_helper.c - Unity 对象遍历与组件查找
// 编译: aarch64-linux-gnu-gcc -static -O2 unity_helper.c -o dfm_unity

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/xattr.h>
#include <errno.h>

#define DFM_MEM_XATTR "user.dfm_mem_secret"
#define DFM_MEM_SECRET "dfm_m3m_rw_2024"

struct dfm_mem_request {
    char target_comm[16];
    char target_module[32];
    unsigned long addr;
    size_t size;
    int direction;
    char *buffer;
    int use_module_base;
    int pid;
};

int mark_fd_dfm_mem(int fd) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return setxattr(path, DFM_MEM_XATTR, DFM_MEM_SECRET, strlen(DFM_MEM_SECRET), 0);
}

int unmark_fd(int fd) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return removexattr(path, DFM_MEM_XATTR);
}

ssize_t dfm_mem_read(int fd, const char *comm, const char *module,
                      unsigned long addr, void *buf, size_t size, int use_base, int pid) {
    struct dfm_mem_request req = {0};
    ssize_t ret;

    strncpy(req.target_comm, comm, sizeof(req.target_comm) - 1);
    strncpy(req.target_module, module, sizeof(req.target_module) - 1);
    req.addr = addr;
    req.size = size;
    req.direction = 0;
    req.buffer = buf;
    req.use_module_base = use_base;
    req.pid = pid;

    ret = write(fd, &req, sizeof(req));
    if (ret != sizeof(req)) return -1;

    ret = read(fd, &req, sizeof(req));
    return ret;
}

// Unity 对象头部结构 (Il2Cpp)
typedef struct {
    uint64_t klass;           // 类指针
    uint64_t monitor;         // 监视器
    // 实例字段从这里开始
} Il2CppObject;

typedef struct {
    uint64_t name;            // 类名字符串指针
    uint64_t namespaze;       // 命名空间字符串指针
    uint64_t parent;          // 父类
    uint64_t element_class;   // 元素类(数组用)
    uint64_t cast_class;      // 转换类
    uint64_t declaring_type;  // 声明类型
    uint64_t fields;          // 字段数组
    uint64_t properties;      // 属性数组
    uint64_t methods;         // 方法数组
    uint64_t events;          // 事件数组
    uint64_t field_count;     // 字段数量
    uint64_t property_count;  // 属性数量
    uint64_t method_count;    // 方法数量
    uint64_t event_count;     // 事件数量
    uint64_t size;            // 实例大小
    uint32_t flags;           // 标志
    uint32_t token;           // 元数据 token
} Il2CppClass;

typedef struct {
    uint64_t name;            // 字段名
    uint64_t type;            // 类型
    uint64_t parent;          // 父类
    uint32_t offset;          // 偏移
    uint32_t token;           // token
} Il2CppField;

typedef struct {
    uint64_t name;            // 方法名
    uint64_t return_type;     // 返回类型
    uint64_t parameters;      // 参数数组
    uint64_t generic_params;  // 泛型参数
    uint32_t flags;           // 标志
    uint32_t token;           // token
    uint64_t method_ptr;      // 方法指针
} Il2CppMethod;

// 读取字符串
char *read_string(int fd, uint64_t addr, int pid) {
    if (!addr) return NULL;

    // 先读字符串头部 (长度 + 字符)
    char header[32];
    if (dfm_mem_read(fd, "dfm", "", addr, header, 32, 0, pid) != 32)
        return NULL;

    int32_t len = *(int32_t *)(header + 8);  // Il2CppString: length 在 offset 8
    if (len <= 0 || len > 1024) return NULL;

    char *str = malloc(len * 2 + 1);  // UTF-16
    if (!str) return NULL;

    if (dfm_mem_read(fd, "dfm", "", addr + 16, str, len * 2, 0, pid) != len * 2) {
        free(str);
        return NULL;
    }

    // 简单的 UTF-16 转 ASCII (仅用于调试)
    char *ascii = malloc(len + 1);
    for (int i = 0; i < len; i++) {
        uint16_t c = *(uint16_t *)(str + i * 2);
        ascii[i] = (c < 128) ? (char)c : '?';
    }
    ascii[len] = '\0';

    free(str);
    return ascii;
}

// 读取类名
char *get_class_name(int fd, uint64_t klass_ptr, int pid) {
    if (!klass_ptr) return NULL;

    uint64_t name_ptr;
    if (dfm_mem_read(fd, "dfm", "", klass_ptr + 8, &name_ptr, 8, 0, pid) != 8)
        return NULL;

    return read_string(fd, name_ptr, pid);
}

// 读取命名空间
char *get_namespace(int fd, uint64_t klass_ptr, int pid) {
    if (!klass_ptr) return NULL;

    uint64_t ns_ptr;
    if (dfm_mem_read(fd, "dfm", "", klass_ptr + 16, &ns_ptr, 8, 0, pid) != 8)
        return NULL;

    return read_string(fd, ns_ptr, pid);
}

// 获取对象类型名称
char *get_object_type(int fd, uint64_t obj_ptr, int pid) {
    if (!obj_ptr) return NULL;

    uint64_t klass;
    if (dfm_mem_read(fd, "dfm", "", obj_ptr, &klass, 8, 0, pid) != 8)
        return NULL;

    char *ns = get_namespace(fd, klass, pid);
    char *name = get_class_name(fd, klass, pid);

    if (!ns || !name) {
        free(ns);
        free(name);
        return NULL;
    }

    char *full = malloc(strlen(ns) + strlen(name) + 2);
    sprintf(full, "%s.%s", ns, name);
    free(ns);
    free(name);
    return full;
}

// 遍历堆对象 (简单版本)
void scan_unity_objects(int fd, int pid) {
    // 这里需要配合堆扫描
    // 实际使用时从 scanner.c 找到的对象地址开始分析
    printf("[+] Unity object scanner ready\n");
    printf("    Use: get_object_type(fd, addr, pid) to identify objects\n");
}

// 查找特定类型的所有实例
void find_instances_of_type(int fd, const char *target_ns, const char *target_name, int pid) {
    printf("[+] Searching for %s.%s instances...\n", target_ns, target_name);
    // 需要配合堆遍历实现
}

// 获取字段值
int get_field_value(int fd, uint64_t obj_ptr, const char *field_name, void *out, size_t size, int pid) {
    uint64_t klass;
    if (dfm_mem_read(fd, "dfm", "", obj_ptr, &klass, 8, 0, pid) != 8)
        return -1;

    // 读取类的字段数组
    uint64_t fields_ptr;
    if (dfm_mem_read(fd, "dfm", "", klass + 48, &fields_ptr, 8, 0, pid) != 8)
        return -1;

    uint64_t field_count;
    if (dfm_mem_read(fd, "dfm", "", klass + 80, &field_count, 8, 0, pid) != 8)
        return -1;

    for (uint64_t i = 0; i < field_count; i++) {
        uint64_t field_ptr = fields_ptr + i * 40;  // Il2CppField 大小约 40
        Il2CppField field;

        if (dfm_mem_read(fd, "dfm", "", field_ptr, &field, sizeof(Il2CppField), 0, pid) != sizeof(Il2CppField))
            continue;

        // 读取字段名
        char *fname = read_string(fd, field.name, pid);
        if (!fname) continue;

        if (strcmp(fname, field_name) == 0) {
            // 找到字段，读取值
            uint64_t obj_field_addr = obj_ptr + field.offset;
            if (dfm_mem_read(fd, "dfm", "", obj_field_addr, out, size, 0, pid) == (ssize_t)size) {
                free(fname);
                return 0;
            }
        }
        free(fname);
    }

    return -1;
}

// 设置字段值
int set_field_value(int fd, uint64_t obj_ptr, const char *field_name, void *val, size_t size, int pid) {
    uint64_t klass;
    if (dfm_mem_read(fd, "dfm", "", obj_ptr, &klass, 8, 0, pid) != 8)
        return -1;

    uint64_t fields_ptr;
    if (dfm_mem_read(fd, "dfm", "", klass + 48, &fields_ptr, 8, 0, pid) != 8)
        return -1;

    uint64_t field_count;
    if (dfm_mem_read(fd, "dfm", "", klass + 80, &field_count, 8, 0, pid) != 8)
        return -1;

    for (uint64_t i = 0; i < field_count; i++) {
        uint64_t field_ptr = fields_ptr + i * 40;
        Il2CppField field;

        if (dfm_mem_read(fd, "dfm", "", field_ptr, &field, sizeof(Il2CppField), 0, pid) != sizeof(Il2CppField))
            continue;

        char *fname = read_string(fd, field.name, pid);
        if (!fname) continue;

        if (strcmp(fname, field_name) == 0) {
            uint64_t obj_field_addr = obj_ptr + field.offset;
            int ret = dfm_mem_write(fd, "dfm", "", obj_field_addr, val, size, 0, pid);
            free(fname);
            return ret == (ssize_t)size ? 0 : -1;
        }
        free(fname);
    }

    return -1;
}

// 调用方法 (仅静态方法或通过函数指针)
uint64_t get_method_ptr(int fd, uint64_t klass_ptr, const char *method_name, int pid) {
    uint64_t methods_ptr;
    if (dfm_mem_read(fd, "dfm", "", klass_ptr + 56, &methods_ptr, 8, 0, pid) != 8)
        return 0;

    uint64_t method_count;
    if (dfm_mem_read(fd, "dfm", "", klass_ptr + 88, &method_count, 8, 0, pid) != 8)
        return 0;

    for (uint64_t i = 0; i < method_count; i++) {
        uint64_t method_ptr = methods_ptr + i * 56;  // Il2CppMethod 大小约 56
        Il2CppMethod method;

        if (dfm_mem_read(fd, "dfm", "", method_ptr, &method, sizeof(Il2CppMethod), 0, pid) != sizeof(Il2CppMethod))
            continue;

        char *mname = read_string(fd, method.name, pid);
        if (!mname) continue;

        if (strcmp(mname, method_name) == 0) {
            free(mname);
            return method.method_ptr;
        }
        free(mname);
    }

    return 0;
}

// 示例：修改玩家血量
int set_player_health(int fd, uint64_t player_obj, int health, int pid) {
    return set_field_value(fd, player_obj, "health", &health, 4, pid);
}

// 示例：获取玩家位置
int get_player_position(int fd, uint64_t player_obj, float *pos, int pid) {
    // 假设位置在 transform 组件中
    uint64_t transform;
    if (get_field_value(fd, player_obj, "transform", &transform, 8, pid) != 0)
        return -1;

    if (!transform) return -1;

    uint64_t position;
    if (get_field_value(fd, transform, "position", &position, 8, pid) != 0)
        return -1;

    if (!position) return -1;

    return dfm_mem_read(fd, "dfm", "", position, pos, 12, 0, pid) == 12 ? 0 : -1;
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        printf("Usage: %s <pid> <command> [args]\n", argv[0]);
        printf("Commands:\n");
        printf("  get_type <addr>                    - Get object type name\n");
        printf("  get_field <addr> <field_name>      - Read field value\n");
        printf("  set_field <addr> <field_name> <val> - Write field value\n");
        printf("  get_method <addr> <method_name>    - Get method pointer\n");
        printf("  health <addr> <value>              - Set player health\n");
        printf("  pos <addr>                         - Get player position\n");
        return 1;
    }

    int pid = atoi(argv[1]);
    const char *cmd = argv[2];

    int fd = open("/tmp/unity_marker", O_RDWR | O_CREAT, 0600);
    if (fd < 0) { perror("open"); return 1; }

    if (mark_fd_dfm_mem(fd) < 0) { perror("mark_fd"); close(fd); return 1; }

    if (strcmp(cmd, "get_type") == 0) {
        uint64_t addr = strtoul(argv[3], NULL, 0);
        char *type = get_object_type(fd, addr, pid);
        if (type) { printf("[+] Type: %s\n", type); free(type); }
        else printf("[-] Failed to get type\n");
    }
    else if (strcmp(cmd, "get_field") == 0) {
        uint64_t addr = strtoul(argv[3], NULL, 0);
        const char *field = argv[4];
        if (strstr(field, "int")) {
            int val;
            if (get_field_value(fd, addr, field, &val, 4, pid) == 0)
                printf("[+] %s = %d\n", field, val);
        } else if (strstr(field, "float")) {
            float val;
            if (get_field_value(fd, addr, field, &val, 4, pid) == 0)
                printf("[+] %s = %f\n", field, val);
        } else if (strstr(field, "Vector3")) {
            float val[3];
            if (get_field_value(fd, addr, field, val, 12, pid) == 0)
                printf("[+] %s = (%f, %f, %f)\n", field, val[0], val[1], val[2]);
        } else {
            uint64_t val;
            if (get_field_value(fd, addr, field, &val, 8, pid) == 0)
                printf("[+] %s = 0x%lx\n", field, val);
        }
    }
    else if (strcmp(cmd, "set_field") == 0) {
        uint64_t addr = strtoul(argv[3], NULL, 0);
        const char *field = argv[4];
        if (strstr(field, "int")) {
            int val = atoi(argv[5]);
            set_field_value(fd, addr, field, &val, 4, pid);
        } else if (strstr(field, "float")) {
            float val = atof(argv[5]);
            set_field_value(fd, addr, field, &val, 4, pid);
        }
    }
    else if (strcmp(cmd, "get_method") == 0) {
        uint64_t addr = strtoul(argv[3], NULL, 0);
        const char *method = argv[4];
        // 需要先获取 klass
        uint64_t klass;
        if (dfm_mem_read(fd, "dfm", "", addr, &klass, 8, 0, pid) == 8) {
            uint64_t mptr = get_method_ptr(fd, klass, method, pid);
            if (mptr) printf("[+] Method %s = 0x%lx\n", method, mptr);
        }
    }
    else if (strcmp(cmd, "health") == 0) {
        uint64_t addr = strtoul(argv[3], NULL, 0);
        int val = atoi(argv[4]);
        if (set_player_health(fd, addr, val, pid) == 0)
            printf("[+] Health set to %d\n", val);
        else
            printf("[-] Failed to set health\n");
    }
    else if (strcmp(cmd, "pos") == 0) {
        uint64_t addr = strtoul(argv[3], NULL, 0);
        float pos[3];
        if (get_player_position(fd, addr, pos, pid) == 0)
            printf("[+] Position: (%f, %f, %f)\n", pos[0], pos[1], pos[2]);
        else
            printf("[-] Failed to get position\n");
    }

    unmark_fd(fd);
    close(fd);
    unlink("/tmp/unity_marker");
    return 0;
}