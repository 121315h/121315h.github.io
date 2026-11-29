#include "hide_module.h"
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/module.h>

#define DFM_MEM_MAGIC_XATTR "user.dfm_mem_secret"
#define DFM_MEM_SECRET_VALUE "dfm_m3m_rw_2024"
#define DFM_MEM_MAX_OP 4096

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

static struct rb_root dfm_ranges_root = RB_ROOT;
static DEFINE_SPINLOCK(dfm_ranges_lock);
static int dfm_ranges_count = 0;
#define DFM_MAX_RANGES 512

struct dfm_mem_range {
    struct rb_node node;
    unsigned long start;
    unsigned long end;
    atomic_t refcount;
    int pid;
};

static struct dfm_mem_range *dfm_find_or_create_range(unsigned long start, unsigned long end, int pid)
{
    struct dfm_mem_range *range, *parent = NULL;
    struct rb_node **p = &dfm_ranges_root.rb_node;

    spin_lock(&dfm_ranges_lock);

    while (*p) {
        parent = *p;
        range = rb_entry(parent, struct dfm_mem_range, node);
        if (end <= range->start)
            p = &parent->rb_left;
        else if (start >= range->end)
            p = &parent->rb_right;
        else {
            if (start < range->start) range->start = start;
            if (end > range->end) range->end = end;
            atomic_inc(&range->refcount);
            spin_unlock(&dfm_ranges_lock);
            return range;
        }
    }

    if (dfm_ranges_count >= DFM_MAX_RANGES) {
        spin_unlock(&dfm_ranges_lock);
        return NULL;
    }

    range = kmalloc(sizeof(*range), GFP_ATOMIC);
    if (!range) {
        spin_unlock(&dfm_ranges_lock);
        return NULL;
    }

    range->start = start;
    range->end = end;
    range->pid = pid;
    atomic_set(&range->refcount, 1);
    RB_CLEAR_NODE(&range->node);

    rb_link_node(&range->node, parent, p);
    rb_insert_color(&range->node, &dfm_ranges_root);
    dfm_ranges_count++;

    spin_unlock(&dfm_ranges_lock);
    return range;
}

static void dfm_release_range(struct dfm_mem_range *range)
{
    if (!range) return;
    spin_lock(&dfm_ranges_lock);
    if (atomic_dec_and_test(&range->refcount)) {
        rb_erase(&range->node, &dfm_ranges_root);
        dfm_ranges_count--;
        kfree(range);
    }
    spin_unlock(&dfm_ranges_lock);
}

bool dfm_mem_is_hidden_range(unsigned long addr, size_t size, int pid)
{
    unsigned long start = addr;
    unsigned long end = addr + size;
    struct dfm_mem_range *range;
    struct rb_node *n;

    spin_lock(&dfm_ranges_lock);
    n = dfm_ranges_root.rb_node;
    while (n) {
        range = rb_entry(n, struct dfm_mem_range, node);
        if (end <= range->start)
            n = n->rb_left;
        else if (start >= range->end)
            n = n->rb_right;
        else {
            if (pid == 0 || range->pid == 0 || range->pid == pid) {
                spin_unlock(&dfm_ranges_lock);
                return true;
            }
            n = n->rb_right;
        }
    }
    spin_unlock(&dfm_ranges_lock);
    return false;
}

void dfm_mem_clear_all_ranges(void)
{
    struct dfm_mem_range *range;
    struct rb_node *n, *next;

    spin_lock(&dfm_ranges_lock);
    n = rb_first(&dfm_ranges_root);
    while (n) {
        next = rb_next(n);
        range = rb_entry(n, struct dfm_mem_range, node);
        rb_erase(n, &dfm_ranges_root);
        kfree(range);
        n = next;
    }
    dfm_ranges_count = 0;
    spin_unlock(&dfm_ranges_lock);
}

static int dfm_is_marked_fd(struct file *file)
{
    if (!file || !file->f_inode)
        return 0;

    int ret = vfs_getxattr(file->f_path.dentry, DFM_MEM_MAGIC_XATTR, NULL, 0);
    if (ret <= 0)
        return 0;

    char *value = kmalloc(ret + 1, GFP_KERNEL);
    if (!value)
        return 0;

    ret = vfs_getxattr(file->f_path.dentry, DFM_MEM_MAGIC_XATTR, value, ret);
    if (ret > 0) {
        value[ret] = '\0';
        if (strcmp(value, DFM_MEM_SECRET_VALUE) == 0) {
            kfree(value);
            return 1;
        }
    }
    kfree(value);
    return 0;
}

static struct task_struct *dfm_find_target_task(const char *comm, int pid)
{
    struct task_struct *task;
    if (pid > 0)
        return pid_task(find_vpid(pid), PIDTYPE_PID);

    rcu_read_lock();
    for_each_process(task) {
        if (task->comm && strstr(task->comm, comm)) {
            get_task_struct(task);
            rcu_read_unlock();
            return task;
        }
    }
    rcu_read_unlock();
    return NULL;
}

static unsigned long dfm_get_module_base(struct task_struct *task, const char *module_name)
{
    struct mm_struct *mm = get_task_mm(task);
    if (!mm)
        return 0;

    unsigned long base = 0;
    struct vm_area_struct *vma;

    down_read(&mm->mmap_lock);
    for (vma = mm->mmap; vma; vma = vma->vm_next) {
        if (vma->vm_file && vma->vm_file->f_path.dentry) {
            const char *name = vma->vm_file->f_path.dentry->d_name.name;
            if (name && strstr(name, module_name)) {
                base = vma->vm_start;
                break;
            }
        }
    }
    up_read(&mm->mmap_lock);
    mmput(mm);

    return base;
}

static ssize_t dfm_mem_process_request(struct file *file, struct dfm_mem_request *req)
{
    struct task_struct *target = dfm_find_target_task(req->target_comm, req->pid);
    if (!target)
        return -ESRCH;

    unsigned long real_addr = req->addr;
    if (req->use_module_base && req->target_module[0]) {
        unsigned long base = dfm_get_module_base(target, req->target_module);
        if (!base) {
            put_task_struct(target);
            return -ENOENT;
        }
        real_addr += base;
    }

    if (req->size > DFM_MEM_MAX_OP || !req->buffer || !req->size) {
        put_task_struct(target);
        return -EINVAL;
    }

    char *kbuf = kmalloc(req->size, GFP_KERNEL);
    if (!kbuf) {
        put_task_struct(target);
        return -ENOMEM;
    }

    ssize_t ret = 0;
    if (req->direction == 0) {
        ret = access_process_vm(target, real_addr, kbuf, req->size, FOLL_FORCE);
        if (ret > 0 && copy_to_user(req->buffer, kbuf, ret))
            ret = -EFAULT;
    } else {
        if (copy_from_user(kbuf, req->buffer, req->size)) {
            ret = -EFAULT;
        } else {
            ret = access_process_vm(target, real_addr, kbuf, req->size, FOLL_FORCE | FOLL_WRITE);
        }
    }

    if (ret > 0) {
        struct dfm_mem_range *range = dfm_find_or_create_range(real_addr, real_addr + ret, target->pid);
        if (range)
            dfm_release_range(range);
    }

    kfree(kbuf);
    put_task_struct(target);
    return ret;
}

ssize_t dfm_mem_stealth_read(struct file *file, char __user *buf, size_t count, loff_t *pos)
{
    if (!dfm_is_marked_fd(file))
        return -EINVAL;

    if (count != sizeof(struct dfm_mem_request))
        return -EINVAL;

    struct dfm_mem_request req;
    if (copy_from_user(&req, buf, sizeof(req)))
        return -EFAULT;

    ssize_t ret = dfm_mem_process_request(file, &req);
    return ret ? ret : req.size;
}

ssize_t dfm_mem_stealth_write(struct file *file, const char __user *buf, size_t count, loff_t *pos)
{
    return dfm_mem_stealth_read(file, (char __user *)buf, count, pos);
}

int dfm_mark_fd(int fd)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return setxattr(path, DFM_MEM_MAGIC_XATTR, DFM_MEM_SECRET_VALUE,
                    strlen(DFM_MEM_SECRET_VALUE), 0);
}

int dfm_unmark_fd(int fd)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return removexattr(path, DFM_MEM_MAGIC_XATTR);
}