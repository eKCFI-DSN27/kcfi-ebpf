KERNEL_SRC := $(abspath ../linux)
SUBDIR     := $(PWD)

# Ensure the attacker can include <kcfi_playground/playground_api.h>.
ccflags-y := -I$(KERNEL_SRC)/kcfi_playground

obj-m := kcfi_attacker.o
kcfi_attacker-y := attacker_main.o

.PHONY: modules clean

modules:
	$(MAKE) -C $(KERNEL_SRC) M=$(SUBDIR) modules

clean:
	$(RM) .*.cmd *.ko *.mod *.mod.c *.o Module.symvers modules.order
