// scanner.c - 内存扫描器 (配合 kernel_hide.ko 隐蔽读写)
// 编译: aarch64-linux-gnu-gcc -static -O2 scanner.c -o dfm_scanner

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/xattr.h>
#include <errno.h>
#include <pthread.h>

#define KERN_RW_XATTR "user.kern_rw_secret"
#define KERN_RW_SECRET "k3rn3l_rw_h1d3"
#define DFM_MEM_XATTR "user.dfm_mem_secret"
#define DFM_MEM_SECRET "dfm_m3m_rw_2024"

#define MAX_SCAN_SIZE (64 * 1024 * 1024)  // 64MB

struct kern_rw_request {
    unsigned long addr;
    size_t size;
    int direction;
    char *buffer;
};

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

int mark_fd_kern_rw(int fd) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return setxattr(path, KERN_RW_XATTR, KERN_RW_SECRET, strlen(KERN_RW_SECRET), 0);
}

int mark_fd_dfm_mem(int fd) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return setxattr(path, DFM_MEM_XATTR, DFM_MEM_SECRET, strlen(DFM_MEM_SECRET), 0);
}

int unmark_fd(int fd, const char *attr) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return removexattr(path, attr);
}

ssize_t kern_rw_read(int fd, unsigned long addr, void *buf, size_t size) {
    struct kern_rw_request req = {0};
    ssize_t ret;

    req.addr = addr;
    req.size = size;
    req.direction = 0;
    req.buffer = buf;

    ret = write(fd, &req, sizeof(req));
    if (ret != sizeof(req)) return -1;

    ret = read(fd, &req, sizeof(req));
    return ret;
}

ssize_t kern_rw_write(int fd, unsigned long addr, const void *buf, size_t size) {
    struct kern_rw_request req = {0};
    ssize_t ret;

    req.addr = addr;
    req.size = size;
    req.direction = 1;
    req.buffer = (char *)buf;

    ret = write(fd, &req, sizeof(req));
    if (ret != sizeof(req)) return -1;

    ret = read(fd, &req, sizeof(req));
    return ret;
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

ssize_t dfm_mem_write(int fd, const char *comm, const char *module,
                       unsigned long addr, const void *buf, size_t size, int use_base, int pid) {
    struct dfm_mem_request req = {0};
    ssize_t ret;

    strncpy(req.target_comm, comm, sizeof(req.target_comm) - 1);
    strncpy(req.target_module, module, sizeof(req.target_module) - 1);
    req.addr = addr;
    req.size = size;
    req.direction = 1;
    req.buffer = (char *)buf;
    req.use_module_base = use_base;
    req.pid = pid;

    ret = write(fd, &req, sizeof(req));
    if (ret != sizeof(req)) return -1;

    ret = read(fd, &req, sizeof(req));
    return ret;
}

typedef struct {
    unsigned long start;
    unsigned long end;
    char perms[16];
    char path[256];
} mem_region_t;

int parse_maps(pid_t pid, mem_region_t **regions, int *count) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);

    FILE *f = fopen(path, "r");
    if (!f) return -1;

    int capacity = 1024;
    *regions = malloc(capacity * sizeof(mem_region_t));
    *count = 0;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long start, end;
        char perms[16], offset[32], dev[16], inode[32], path[256];

        int n = sscanf(line, "%lx-%lx %15s %31s %15s %31s %255s",
                       &start, &end, perms, offset, dev, inode, path);
        if (n < 6) continue;

        if (strstr(perms, "r") == NULL) continue;  // 只扫描可读区域

        // 跳过内核模块、vdso、vsyscall 等
        if (strstr(path, "[vdso]") || strstr(path, "[vsyscall]") ||
            strstr(path, "kernel_hide")) continue;

        if (*count >= capacity) {
            capacity *= 2;
            *regions = realloc(*regions, capacity * sizeof(mem_region_t));
        }

        (*regions)[*count] = (mem_region_t){
            .start = start, .end = end
        };
        strncpy((*regions)[*count].perms, perms, 15);
        strncpy((*regions)[*count].path, path, 255);
        (*count)++;
    }

    fclose(f);
    return 0;
}

typedef struct {
    unsigned long addr;
    size_t size;
    char *pattern;
    char *mask;
} scan_task_t;

void *scan_worker(void *arg) {
    scan_task_t *task = (scan_task_t *)arg;
    int fd = open("/tmp/scan_marker", O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        perror("open marker");
        return NULL;
    }

    mark_fd_dfm_mem(fd);

    char *buf = malloc(task->size);
    if (!buf) {
        close(fd);
        return NULL;
    }

    for (unsigned long addr = task->start; addr < task->end; addr += task->size) {
        size_t read_size = task->size;
        if (addr + read_size > task->end)
            read_size = task->end - addr;

        ssize_t ret = dfm_mem_read(fd, "dfm", "", addr, buf, read_size, 0, 0);
        if (ret > 0) {
            for (size_t i = 0; i <= (size_t)ret - task->size; i++) {
                int match = 1;
                for (size_t j = 0; j < task->size; j++) {
                    if (task->mask[j] == 'x' && buf[i+j] != task->pattern[j]) {
                        match = 0;
                        break;
                    }
                }
                if (match) {
                    printf("[+] Found at 0x%lx\n", addr + i);
                }
            }
        }
    }

    free(buf);
    unmark_fd(fd, DFM_MEM_XATTR);
    close(fd);
    unlink("/tmp/scan_marker");
    return NULL;
}

int scan_memory(pid_t pid, const char *pattern_str, int threads) {
    mem_region_t *regions;
    int count;

    if (parse_maps(pid, &regions, &count) < 0) {
        perror("parse_maps");
        return -1;
    }

    printf("[+] Found %d readable regions\n", count);

    // 解析模式串 (IDA 风格: 48 89 5C 24 ? 48 89 74 24 ?)
    size_t pattern_len = strlen(pattern_str) / 3 + 1;
    char *pattern = malloc(pattern_len);
    char *mask = malloc(pattern_len);
    size_t plen = 0;

    char *token = strtok(strdup(pattern_str), " ");
    while (token && plen < pattern_len) {
        if (strcmp(token, "?") == 0 || strcmp(token, "??") == 0) {
            pattern[plen] = 0;
            mask[plen] = '?';
        } else {
            pattern[plen] = strtol(token, NULL, 16);
            mask[plen] = 'x';
        }
        plen++;
        token = strtok(NULL, " ");
    }

    printf("[+] Pattern length: %zu bytes\n", plen);

    // 多线程扫描
    pthread_t *tids = malloc(threads * sizeof(pthread_t));
    scan_task_t *tasks = malloc(threads * sizeof(scan_task_t));

    for (int r = 0; r < count; r++) {
        unsigned long region_size = regions[r].end - regions[r].start;
        if (region_size < plen) continue;

        // 简单单线程扫描 (生产环境应用线程池)
        int fd = open("/tmp/scan_marker", O_RDWR | O_CREAT, 0600);
        if (fd < 0) continue;

        mark_fd_dfm_mem(fd);

        char *buf = malloc(4096);
        if (!buf) { close(fd); continue; }

        for (unsigned long addr = regions[r].start; addr < regions[r].end; addr += 4096) {
            size_t read_size = 4096;
            if (addr + read_size > regions[r].end)
                read_size = regions[r].end - addr;

            ssize_t ret = dfm_mem_read(fd, "dfm", "", addr, buf, read_size, 0, pid);
            if (ret > 0) {
                for (size_t i = 0; i <= (size_t)ret - plen; i++) {
                    int match = 1;
                    for (size_t j = 0; j < plen; j++) {
                        if (mask[j] == 'x' && buf[i+j] != pattern[j]) {
                            match = 0;
                            break;
                        }
                    }
                    if (match) {
                        printf("[+] Match at 0x%lx (in %s)\n", addr + i, regions[r].path);
                    }
                }
            }
        }

        free(buf);
        unmark_fd(fd, DFM_MEM_XATTR);
        close(fd);
        unlink("/tmp/scan_marker");
    }

    free(regions);
    free(pattern);
    free(mask);
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        printf("Usage: %s <pid> <pattern> [threads]\n", argv[0]);
        printf("Pattern format: \"48 89 5C 24 ? 48 89 74 24 ?\"\n");
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    const char *pattern = argv[2];
    int threads = argc > 3 ? atoi(argv[3]) : 4;

    printf("[+] Scanning PID %d for pattern: %s\n", pid, pattern);
    return scan_memory(pid, pattern, threads);
}