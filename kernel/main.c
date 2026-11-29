#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/vmalloc.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/kallsyms.h>
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/livepatch.h>
#include <linux/moduleparam.h>
#include <linux/version.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <asm/set_memory.h>

#include "hide_module.h"
#include "hide_sysfs.h"
#include "hide_vmalloc.h"
#include "hide_modtree.h"
#include "hide_kallsyms.h"
#include "hide_logs.h"
#include "anti_detect.h"

extern int setup_kern_rw_stealth(void);
extern void cleanup_kern_rw_stealth(void);
extern int setup_ace_protection(void);
extern void cleanup_ace_protection(void);
extern void set_dfm_target(const char *comm, const char *pkg);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("kernel_hide");
MODULE_DESCRIPTION("DFM Kernel Anti-Cheat Evasion Framework");
MODULE_VERSION("2.0");

static bool hide_on_load = true;
module_param(hide_on_load, bool, 0444);
MODULE_PARM_DESC(hide_on_load, "Auto-hide module on load (default: true)");

static bool enable_anti_detect = true;
module_param(enable_anti_detect, bool, 0444);
MODULE_PARM_DESC(enable_anti_detect, "Enable active anti-detection (ftrace hooks, proc filtering)");

static bool enable_kern_rw_stealth = true;
module_param(enable_kern_rw_stealth, bool, 0444);
MODULE_PARM_DESC(enable_kern_rw_stealth, "Enable stealth kernel memory RW via ftrace hooks (no device nodes)");

static bool enable_ace_protection = true;
module_param(enable_ace_protection, bool, 0444);
MODULE_PARM_DESC(enable_ace_protection, "Enable ACE anti-cheat specific protections");

static char *dfm_target_comm = "dfm";
module_param(dfm_target_comm, charp, 0444);
MODULE_PARM_DESC(dfm_target_comm, "Target process comm name (default: dfm)");

static char *dfm_target_pkg = "com.tencent.dfm";
module_param(dfm_target_pkg, charp, 0444);
MODULE_PARM_DESC(dfm_target_pkg, "Target package name (default: com.tencent.dfm)");

static struct module *this_module_ptr = NULL;

int __init kernel_hide_init(void)
{
    pr_info("kernel_hide: Loading DFM Anti-Cheat Evasion Framework v2.0\n");

    this_module_ptr = THIS_MODULE;

    if (dfm_target_comm && dfm_target_pkg)
        set_dfm_target(dfm_target_comm, dfm_target_pkg);

    if (enable_kern_rw_stealth) {
        if (setup_kern_rw_stealth() != 0) {
            pr_err("kernel_hide: Failed to initialize stealth kernel RW\n");
        } else {
            pr_info("kernel_hide: Stealth kernel RW ready (no /dev nodes, no sysfs)\n");
        }
    }

    if (enable_ace_protection) {
        if (setup_ace_protection() != 0) {
            pr_err("kernel_hide: Failed to initialize ACE protection\n");
        } else {
            pr_info("kernel_hide: ACE protection activated\n");
        }
    }

    if (hide_on_load) {
        pr_info("kernel_hide: Auto-hiding module...\n");

        if (hide_module_from_list() != 0) {
            pr_err("kernel_hide: Failed to hide from module list\n");
            return -EFAULT;
        }

        if (hide_module_sysfs() != 0) {
            pr_err("kernel_hide: Failed to hide from sysfs\n");
        }

        if (hide_module_vmalloc() != 0) {
            pr_err("kernel_hide: Failed to hide from vmallocinfo\n");
        }

        if (hide_module_modtree() != 0) {
            pr_err("kernel_hide: Failed to hide from mod_tree\n");
        }

        if (hide_module_kallsyms() != 0) {
            pr_err("kernel_hide: Failed to filter kallsyms\n");
        }

        if (hide_module_logs() != 0) {
            pr_err("kernel_hide: Failed to filter kernel logs\n");
        }

        if (enable_anti_detect) {
            if (setup_anti_detection() != 0) {
                pr_err("kernel_hide: Failed to setup anti-detection\n");
            }
        }

        pr_info("kernel_hide: Module hidden successfully\n");
    }

    return 0;
}

void __exit kernel_hide_exit(void)
{
    pr_info("kernel_hide: Unloading, restoring visibility...\n");

    if (enable_anti_detect) {
        cleanup_anti_detection();
    }

    if (enable_ace_protection) {
        cleanup_ace_protection();
    }

    restore_module_logs();
    restore_module_kallsyms();
    restore_module_modtree();
    restore_module_vmalloc();
    restore_module_sysfs();
    restore_module_list();

    if (enable_kern_rw_stealth) {
        cleanup_kern_rw_stealth();
    }

    pr_info("kernel_hide: Cleanup complete\n");
}

module_init(kernel_hide_init);
module_exit(kernel_hide_exit);