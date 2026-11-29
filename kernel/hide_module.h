#ifndef _KERNEL_HIDE_H
#define _KERNEL_HIDE_H

#include <linux/module.h>
#include <linux/list.h>
#include <linux/kobject.h>
#include <linux/vmalloc.h>
#include <linux/rbtree.h>
#include <linux/latch_tree.h>
#include <linux/kallsyms.h>
#include <linux/proc_fs.h>
#include <linux/ftrace.h>
#include <linux/kprobes.h>

struct hidden_module_state {
    struct list_head list;
    struct kobject kobj;
    struct module_kobject mkobj;
    struct vmap_area *vmap_area;
    struct latch_tree_node mod_tree_node;
    bool hidden;
};

extern struct module *this_module_ptr;

int hide_module_from_list(void);
void restore_module_list(void);

int hide_module_sysfs(void);
void restore_module_sysfs(void);

int hide_module_vmalloc(void);
void restore_module_vmalloc(void);

int hide_module_modtree(void);
void restore_module_modtree(void);

int hide_module_kallsyms(void);
void restore_module_kallsyms(void);

int hide_module_logs(void);
void restore_module_logs(void);

int setup_anti_detection(void);
void cleanup_anti_detection(void);

struct vmap_area *find_vmap_area(unsigned long addr);
int remove_vmap_area(struct vmap_area *va);

/* 隐蔽内核读写对外接口 */
int setup_kern_rw_stealth(void);
void cleanup_kern_rw_stealth(void);
bool kern_rw_should_hide_kcore(unsigned long addr, size_t size);
bool kern_rw_should_hide_vmalloc(struct vmap_area *va);
int mark_fd_for_kern_rw(int fd);

/* DFM 专用内存接口 */
ssize_t dfm_mem_stealth_read(struct file *file, char __user *buf, size_t count, loff_t *pos);
ssize_t dfm_mem_stealth_write(struct file *file, const char __user *buf, size_t count, loff_t *pos);
bool dfm_mem_is_hidden_range(unsigned long addr, size_t size, int pid);
void dfm_mem_clear_all_ranges(void);
int dfm_mark_fd(int fd);
int dfm_unmark_fd(int fd);

/* ACE 对抗接口 */
int setup_ace_protection(void);
void cleanup_ace_protection(void);
void set_dfm_target(const char *comm, const char *pkg);

#endif