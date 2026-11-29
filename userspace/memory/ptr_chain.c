// ptr_chain.c - 指针链解析器 (多级指针解析)
// 编译: aarch64-linux-gnu-gcc -static -O2 ptr_chain.c -o dfm_ptrs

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

ssize_t dfm_mem_read_ptr(int fd, const char *comm, const char *module,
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

typedef struct {
    unsigned long base;
    int offsets[16];
    int depth;
    char module[32];
    char comm[16];
    int use_base;
} ptr_chain_t;

unsigned long resolve_ptr_chain(int fd, const ptr_chain_t *chain, int pid) {
    unsigned long addr = chain->base;
    char *buf = malloc(8);

    for (int i = 0; i < chain->depth; i++) {
        if (i == 0 && chain->use_base) {
            // 第一个偏移是相对模块基址的
            // addr 已经是模块基址 + base
        } else {
            addr += chain->offsets[i];
        }

        // 读取指针
        ssize_t ret = dfm_mem_read_ptr(fd, chain->comm, chain->module, addr, buf, 8, 0, pid);
        if (ret != 8) {
            printf("[-] Failed to read pointer at level %d (0x%lx)\n", i, addr);
            free(buf);
            return 0;
        }

        addr = *(uint64_t *)buf;
        if (addr == 0) {
            printf("[-] Null pointer at level %d\n", i);
            free(buf);
            return 0;
        }

        printf("[+] Level %d: 0x%lx\n", i, addr);
    }

    free(buf);
    return addr;
}

// 预定义常用指针链 (偏移需根据版本更新)
ptr_chain_t known_chains[] = {
    {
        .comm = "dfm",
        .module = "libil2cpp.so",
        .base = 0x1234560,  // PlayerController 静态实例偏移
        .offsets = { 0x10, 0x28, 0x50, 0x18 },  // PlayerController -> player -> character -> health
        .depth = 4,
        .use_base = 1
    },
    {
        .comm = "dfm",
        .module = "libil2cpp.so",
        .base = 0x1234780,  // EntityManager 实例偏移
        .offsets = { 0x20, 0x10 },  // EntityManager -> entityList -> firstEntity
        .depth = 2,
        .use_base = 1
    },
    {
        .comm = "dfm",
        .module = "libunity.so",
        .base = 0x1234900,  // Camera.main 偏移
        .offsets = { 0x30, 0x48 },  // Camera -> transform -> position
        .depth = 2,
        .use_base = 1
    },
};

#define CHAIN_COUNT (sizeof(known_chains) / sizeof(ptr_chain_t))

void list_chains() {
    printf("Known pointer chains:\n");
    for (int i = 0; i < CHAIN_COUNT; i++) {
        printf("  [%d] %s (base=0x%lx, depth=%d)\n",
               i, known_chains[i].module, known_chains[i].base, known_chains[i].depth);
    }
}

int resolve_chain(int fd, int chain_idx, int pid) {
    if (chain_idx < 0 || chain_idx >= CHAIN_COUNT) {
        printf("Invalid chain index\n");
        return -1;
    }

    unsigned long addr = resolve_ptr_chain(fd, &known_chains[chain_idx], pid);
    if (addr) {
        printf("[+] Final address: 0x%lx\n", addr);
    }
    return addr ? 0 : -1;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <command> [args]\n", argv[0]);
        printf("Commands:\n");
        printf("  list                          - List known chains\n");
        printf("  resolve <chain_idx> [pid]     - Resolve a chain\n");
        printf("  custom <base> <offsets...>    - Resolve custom chain\n");
        list_chains();
        return 1;
    }

    if (strcmp(argv[1], "list") == 0) {
        list_chains();
        return 0;
    }

    int fd = open("/tmp/ptr_marker", O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        perror("open marker");
        return 1;
    }

    if (mark_fd_dfm_mem(fd) < 0) {
        perror("mark_fd");
        close(fd);
        return 1;
    }

    int pid = 0;

    if (strcmp(argv[1], "resolve") == 0) {
        if (argc < 3) {
            printf("Usage: %s resolve <chain_idx> [pid]\n", argv[0]);
            close(fd);
            return 1;
        }
        int idx = atoi(argv[2]);
        if (argc > 3) pid = atoi(argv[3]);
        resolve_chain(fd, idx, pid);
    }
    else if (strcmp(argv[1], "custom") == 0) {
        if (argc < 4) {
            printf("Usage: %s custom <base> <offset1> [offset2] ... [pid]\n", argv[0]);
            close(fd);
            return 1;
        }

        ptr_chain_t chain = {0};
        chain.comm[0] = 'd'; chain.comm[1] = 'f'; chain.comm[2] = 'm'; chain.comm[3] = 0;
        strcpy(chain.module, "libil2cpp.so");
        chain.base = strtoul(argv[2], NULL, 0);
        chain.use_base = 1;

        int offset_count = 0;
        for (int i = 3; i < argc; i++) {
            if (i == argc - 1 && argv[i][0] >= '0' && argv[i][0] <= '9' && atoi(argv[i]) > 1000) {
                pid = atoi(argv[i]);
                break;
            }
            if (offset_count < 16) {
                chain.offsets[offset_count++] = strtol(argv[i], NULL, 0);
            }
        }
        chain.depth = offset_count;

        unsigned long addr = resolve_ptr_chain(fd, &chain, pid);
        if (addr) {
            printf("[+] Final address: 0x%lx\n", addr);
        }
    }

    unmark_fd(fd);
    close(fd);
    unlink("/tmp/ptr_marker");
    return 0;
}