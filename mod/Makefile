KERNEL_SRC := $(abspath ../linux)
SUBDIR     := $(PWD)

obj-m := ekcfi.o
ekcfi-y := ekcfi_main.o ekcfi_tramp_$(BITS).o

.PHONY: modules clean

modules:
	$(MAKE) -C $(KERNEL_SRC) M=$(SUBDIR) modules

clean:
	$(RM) .*.cmd *.ko *.mod *.mod.c *.o Module.symvers modules.order
