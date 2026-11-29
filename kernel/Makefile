obj-m += kernel_hide.o

kernel_hide-objs := main.o hide_module.o hide_sysfs.o hide_vmalloc.o hide_modtree.o \
                    hide_kallsyms.o hide_logs.o anti_detect.o hide_kernrw.o \
                    anti_ace.o dfm_mem.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

install:
	insmod kernel_hide.ko

uninstall:
	rmmod kernel_hide

.PHONY: all clean install uninstall