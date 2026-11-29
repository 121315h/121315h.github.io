#include "hide_module.h"
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/netlink.h>
#include <linux/connector.h>
#include <linux/binfmts.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/pid_namespace.h>

static struct ftrace_ops ace_hooks[] = {
    { .name = "proc_pid_mem_read", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "proc_pid_maps_read", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "ptrace_attach", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "kernel_read", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "process_vm_readv", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "memfd_create", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "bpf_prog_load", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "netlink_sendmsg", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "security_file_permission", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
    { .name = "vfs_read", .func = NULL, .original = NULL, .flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION_SAFE | FTRACE_OPS_FL_IPMODIFY },
};

#define ACE_HOOK_COUNT ARRAY_SIZE(ace_hooks)

static bool ace_active = false;

static ssize_t (*real_proc_pid_mem_read)(struct file *, char __user *, size_t, loff_t *);
static ssize_t (*real_proc_pid_maps_read)(struct file *, char __user *, size_t, loff_t *);
static long (*real_ptrace_attach)(long, long, unsigned long, unsigned long);
static ssize_t (*real_kernel_read)(struct file *, char __user *, size_t, loff_t *);
static ssize_t (*real_process_vm_readv)(struct pid *, const struct iovec *, unsigned long, struct iovec *, unsigned long, unsigned long);
static long (*real_memfd_create)(unsigned long, unsigned long);
static int (*real_bpf_prog_load)(union bpf_attr *);
static int (*real_netlink_sendmsg)(struct socket *, struct msghdr *, int);
static int (*real_security_file_permission)(struct file *, int);
static ssize_t (*real_vfs_read)(struct file *, char __user *, size_t, loff_t *);

static struct task_struct *dfm_target_task = NULL;
static char target_comm[16] = "dfm";
static char target_pkg[64] = "com.tencent.dfm";

static bool is_ace_process(struct task_struct *task)
{
    if (!task || !task->comm)
        return false;

    const char *comm = task->comm;
    if (strstr(comm, "ace") ||
        strstr(comm, "anti_cheat") ||
        strstr(comm, "tencent_ac") ||
        strstr(comm, "security") ||
        strstr(comm, "risk"))
        return true;

    if (task->cred && task->cred->uid.val == 0) {
        if (strstr(comm, "system_server") ||
            strstr(comm, "init") ||
            strstr(comm, "logd"))
            return true;
    }

    return false;
}

static bool is_target_game(struct task_struct *task)
{
    if (!task || !task->comm)
        return false;

    const char *comm = task->comm;
    return (strstr(comm, "dfm") ||
            strstr(comm, "deltaforce") ||
            strstr(comm, target_pkg) ||
            strstr(comm, target_comm));
}

static struct pid *get_proc_pid(struct dentry *dentry)
{
    struct inode *inode = d_inode(dentry);
    if (!inode)
        return NULL;

    struct pid_namespace *ns = inode->i_sb->s_fs_info;
    if (!ns)
        return NULL;

    unsigned long pid = inode->i_ino;
    return find_get_pid(pid);
}

static bool is_ace_accessing_target(struct task_struct *caller, struct pid *target_pid)
{
    if (!caller || !target_pid)
        return false;

    struct task_struct *target = pid_task(target_pid, PIDTYPE_PID);
    if (!target)
        return false;

    return is_ace_process(caller) && is_target_game(target);
}

static asmlinkage ssize_t hooked_proc_pid_mem_read(struct file *file, char __user *buf,
                                                    size_t count, loff_t *pos)
{
    struct task_struct *caller = current;
    struct pid *target_pid = get_proc_pid(file->f_path.dentry->d_parent);

    if (is_ace_accessing_target(caller, target_pid)) {
        if (target_pid)
            put_pid(target_pid);
        return -EIO;
    }

    if (target_pid)
        put_pid(target_pid);

    return real_proc_pid_mem_read ? real_proc_pid_mem_read(file, buf, count, pos) : -EINVAL;
}

static asmlinkage ssize_t hooked_proc_pid_maps_read(struct file *file, char __user *buf,
                                                     size_t count, loff_t *pos)
{
    struct task_struct *caller = current;
    struct pid *target_pid = get_proc_pid(file->f_path.dentry->d_parent);

    if (is_ace_accessing_target(caller, target_pid)) {
        if (target_pid)
            put_pid(target_pid);
        return filter_maps_for_ace(file, buf, count, pos);
    }

    if (target_pid)
        put_pid(target_pid);

    return real_proc_pid_maps_read ? real_proc_pid_maps_read(file, buf, count, pos) : -EINVAL;
}

static ssize_t filter_maps_for_ace(struct file *file, char __user *buf, size_t count, loff_t *pos)
{
    char *kbuf = kmalloc(PAGE_SIZE, GFP_KERNEL);
    if (!kbuf)
        return -ENOMEM;

    ssize_t ret = real_proc_pid_maps_read ? real_proc_pid_maps_read(file, kbuf, PAGE_SIZE - 1, pos) : 0;
    if (ret <= 0) {
        kfree(kbuf);
        return ret;
    }
    kbuf[ret] = '\0';

    char *filtered = kmalloc(PAGE_SIZE, GFP_KERNEL);
    if (!filtered) {
        kfree(kbuf);
        return -ENOMEM;
    }

    char *src = kbuf;
    char *dst = filtered;
    size_t remaining = PAGE_SIZE - 1;
    size_t written = 0;

    while (*src && remaining > 1) {
        char *line_end = strchr(src, '\n');
        if (!line_end)
            line_end = src + strlen(src);
        else
            line_end++;

        size_t line_len = line_end - src;
        bool hide_line = false;

        if (strstr(src, "libil2cpp.so") ||
            strstr(src, "libunity.so") ||
            strstr(src, "libUE4.so") ||
            strstr(src, "[heap]") ||
            strstr(src, "[stack]") ||
            strstr(src, "kernel_hide")) {
            hide_line = true;
        }

        if (!hide_line && line_len <= remaining) {
            memcpy(dst, src, line_len);
            dst += line_len;
            written += line_len;
            remaining -= line_len;
        }

        src = line_end;
    }

    if (written > *pos) {
        size_t copy_len = min(count, written - *pos);
        if (copy_to_user(buf, filtered + *pos, copy_len)) {
            kfree(kbuf);
            kfree(filtered);
            return -EFAULT;
        }
        ret = copy_len;
    } else {
        ret = 0;
    }

    kfree(kbuf);
    kfree(filtered);
    return ret;
}

static asmlinkage long hooked_ptrace_attach(long request, long pid, unsigned long addr, unsigned long data)
{
    if (request == PTRACE_ATTACH || request == PTRACE_TRACEME) {
        struct task_struct *caller = current;
        struct task_struct *target = pid_task(find_vpid(pid), PIDTYPE_PID);

        if (target && is_ace_process(caller) && is_target_game(target))
            return -EPERM;
    }

    return real_ptrace_attach ? real_ptrace_attach(request, pid, addr, data) : -EINVAL;
}

static asmlinkage ssize_t hooked_kernel_read(struct file *file, char __user *buf,
                                              size_t count, loff_t *pos)
{
    if (is_ace_process(current)) {
        const char *filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : "";
        if (strstr(filename, "mem") || strstr(filename, "maps") || strstr(filename, "kcore"))
            return -EIO;
    }

    return real_kernel_read ? real_kernel_read(file, buf, count, pos) : -EINVAL;
}

static asmlinkage ssize_t hooked_process_vm_readv(struct pid *pid, const struct iovec *lvec,
                                                   unsigned long liovcnt, struct iovec *rvec,
                                                   unsigned long riovcnt, unsigned long flags)
{
    if (is_ace_process(current) && pid) {
        struct task_struct *target = pid_task(pid, PIDTYPE_PID);
        if (target && is_target_game(target))
            return -EIO;
    }

    return real_process_vm_readv ? real_process_vm_readv(pid, lvec, liovcnt, rvec, riovcnt, flags) : -EINVAL;
}

static asmlinkage long hooked_memfd_create(unsigned long ufd_name, unsigned long uflags)
{
    if (is_ace_process(current)) {
        char name[64];
        if (copy_from_user(name, (void __user *)ufd_name, sizeof(name) - 1) == 0) {
            name[sizeof(name) - 1] = '\0';
            if (strstr(name, "ace") || strstr(name, "dump") || strstr(name, "mem"))
                return -EPERM;
        }
    }

    return real_memfd_create ? real_memfd_create(ufd_name, uflags) : -EINVAL;
}

static asmlinkage int hooked_bpf_prog_load(union bpf_attr *attr)
{
    int ret = real_bpf_prog_load ? real_bpf_prog_load(attr) : -EINVAL;

    if (ret >= 0) {
        struct bpf_prog *prog = bpf_prog_get(ret);
        if (prog && prog->aux && prog->aux->name) {
            const char *name = prog->aux->name;
            if (strstr(name, "ace") || strstr(name, "falco") || strstr(name, "tracee") ||
                strstr(name, "anti_cheat") || strstr(name, "security")) {
                pr_info("kernel_hide: ACE-related BPF program loaded: %s\n", name);
            }
        }
        if (prog)
            bpf_prog_put(prog);
    }

    return ret;
}

static asmlinkage int hooked_netlink_sendmsg(struct socket *sock, struct msghdr *msg, int flags)
{
    struct netlink_sock *nlk = nlk_sk(sock->sk);
    if (nlk && nlk->portid == NETLINK_KOBJECT_UEVENT) {
        // Filter process connector events
    }

    return real_netlink_sendmsg ? real_netlink_sendmsg(sock, msg, flags) : -EINVAL;
}

static asmlinkage int hooked_security_file_permission(struct file *file, int mask)
{
    if (is_ace_process(current) && file && file->f_path.dentry) {
        const char *name = file->f_path.dentry->d_name.name;
        if (strstr(name, "mem") || strstr(name, "maps") || strstr(name, "kcore"))
            return -EACCES;
    }

    return real_security_file_permission ? real_security_file_permission(file, mask) : 0;
}

static asmlinkage ssize_t hooked_vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
{
    if (is_ace_process(current) && file && file->f_path.dentry) {
        const char *name = file->f_path.dentry->d_name.name;
        if (strstr(name, "mem") || strstr(name, "maps") || strstr(name, "kcore") ||
            strstr(name, "status") || strstr(name, "cmdline"))
            return -EIO;
    }

    return real_vfs_read ? real_vfs_read(file, buf, count, pos) : -EINVAL;
}

static void ftrace_ace_callback(unsigned long ip, unsigned long parent_ip,
                                 struct ftrace_ops *ops, struct ftrace_regs *regs)
{
    struct ftrace_ops *hook = container_of(ops, struct ftrace_ops, ops);
    if (hook->original)
        regs->ip = (unsigned long)hook->original;
}

static int install_ace_hook(int idx)
{
    struct ftrace_ops *op = &ace_hooks[idx];
    const char *name = op->name;

    op->original = (void *)kallsyms_lookup_name(name);
    if (!op->original) {
        pr_warn("kernel_hide: ACE hook symbol %s not found\n", name);
        return -ENOENT;
    }

    op->func = ftrace_ace_callback;
    int ret = ftrace_set_filter_ip(op, (unsigned long)op->original, 0, 0);
    if (ret) {
        pr_err("kernel_hide: ftrace filter %s failed: %d\n", name, ret);
        return ret;
    }

    ret = register_ftrace_function(op);
    if (ret) {
        pr_err("kernel_hide: register %s failed: %d\n", name, ret);
        ftrace_set_filter_ip(op, (unsigned long)op->original, 1, 0);
        return ret;
    }

    pr_info("kernel_hide: ACE hook installed: %s\n", name);
    return 0;
}

static void remove_ace_hook(int idx)
{
    struct ftrace_ops *op = &ace_hooks[idx];
    if (op->original) {
        unregister_ftrace_function(op);
        ftrace_set_filter_ip(op, (unsigned long)op->original, 1, 0);
    }
}

int setup_ace_protection(void)
{
    if (ace_active)
        return 0;

    int failed = 0;
    for (int i = 0; i < ACE_HOOK_COUNT; i++) {
        if (install_ace_hook(i) != 0)
            failed++;
    }

    if (failed == ACE_HOOK_COUNT) {
        pr_err("kernel_hide: All ACE hooks failed\n");
        return -ENOENT;
    }

    ace_active = true;
    pr_info("kernel_hide: ACE protection activated (%d/%d hooks)\n", ACE_HOOK_COUNT - failed, ACE_HOOK_COUNT);
    return 0;
}

void cleanup_ace_protection(void)
{
    if (!ace_active)
        return;

    for (int i = 0; i < ACE_HOOK_COUNT; i++)
        remove_ace_hook(i);

    ace_active = false;
    pr_info("kernel_hide: ACE protection deactivated\n");
}

void set_dfm_target(const char *comm, const char *pkg)
{
    if (comm)
        strncpy(target_comm, comm, sizeof(target_comm) - 1);
    if (pkg)
        strncpy(target_pkg, pkg, sizeof(target_pkg) - 1);
}