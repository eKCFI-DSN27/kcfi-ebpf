"""
Gather LLVM-KCFI equivalence class information from vmlinux binary.
Output JSON file with the following format:

    {
      "caller_addr": {
        "ec_size": int,
        "ec_hash": str
      }
    }

"""

import os
import json
import argparse

def disassemble(vmlinux_path, vmlinux_disas_file):
    assert os.path.isfile(vmlinux_path), \
        f"{vmlinux_path} does not exist."

    if not os.path.isfile(vmlinux_disas_file):
        os.system(f"llvm-objdump -d {vmlinux_path} > {vmlinux_disas_file}")

    vmlinux_disas = []

    with open(vmlinux_disas_file) as f:
        vmlinux_disas = f.readlines()
    vmlinux_disas = [ l.strip() for l in vmlinux_disas ]

    return vmlinux_disas

"""
Example <__cfi_XXX> symbol:

  ffffffff81000270 <__cfi___startup_64>:
  ffffffff81000270: 90                   	nop
  ffffffff81000271: 90                   	nop
  ffffffff81000272: 90                   	nop
  ffffffff81000273: 90                   	nop
  ffffffff81000274: 90                   	nop
  ffffffff81000275: 90                   	nop
  ffffffff81000276: 90                   	nop
  ffffffff81000277: 90                   	nop
  ffffffff81000278: 90                   	nop
  ffffffff81000279: 90                   	nop
  ffffffff8100027a: 90                   	nop
  ffffffff8100027b: b8 69 ba be c0       	movl	$0xc0beba69, %eax       # imm = 0xC0BEBA69

"""
def build_funchash_to_cnt_map_from_disassembly(vmlinux_disas):
    funchash_to_cnt = {}
    is_inside_a__cfi_symbol = False

    for line in vmlinux_disas:
        if "__cfi_" in line and ">:" in line:
            if is_inside_a__cfi_symbol:
                print("Error: we've seen a <__cfi_XXX> symbol but haven't found "
                      "the movl in it and are now seeing another <__cfi_XXX> symbol\n")
                print(line)
                exit(1)
            is_inside_a__cfi_symbol = True
            continue
        if is_inside_a__cfi_symbol and "movl\t" in line:
            funchash = line.split()[-6].split(",")[0].replace("$0x", "")
            if funchash not in funchash_to_cnt:
                funchash_to_cnt[funchash] = 1
            else:
                funchash_to_cnt[funchash] += 1
            is_inside_a__cfi_symbol = False
    return funchash_to_cnt

"""
FIXME what is the implication of using build_funchash_to_cnt_map_from_disassembly()
or using build_funchash_to_cnt_map_from_build_log()?

This needs a patch in LLVM e7b73f76 ("print llvm-kcfi function hash") not
pointed to by submodule. The build log would look like:

  ===***===0xb17e2225===***===
    CC      lib/crypto/utils.o
    CC      security/landlock/syscalls.o

FIXME this function is currently not used nor is the code reviewed in 2026.
"""
def build_funchash_to_cnt_map_from_build_log(build_log):
    funchash_to_cnt = {}
    with open(build_log, 'r') as fp:
        for line in fp.readlines():
            if "===***===" in line.strip():
                tokens = line.strip().split("===***===")
                for item in tokens:
                    if item.strip().startswith('0x', 0, len('0x')):
                        # print(item.strip())
                        funchash = item.strip().replace("0x", "")
                        if funchash not in funchash_to_cnt:
                            funchash_to_cnt[funchash] = 1
                        else:
                            funchash_to_cnt[funchash] += 1

    return funchash_to_cnt

def build_caller_addr_to_ec_size_and_hash_map(vmlinux_path, vmlinux_disas_file, build_log):

    vmlinux_disas = disassemble(vmlinux_path, vmlinux_disas_file)

    funchash_to_cnt = build_funchash_to_cnt_map_from_disassembly(vmlinux_disas)
    # funchash_to_cnt = build_funchash_to_cnt_map_from_build_log(build_log)

    caller_addr_to_ec_size_and_hash = {}
    for i in range(len(vmlinux_disas)):
        """
        Example disassembly around ud2:

        i-3 -> ffffffff81002b97: 41 ba f4 98 bf 5a    	movl	$0x5abf98f4, %r10d      # imm = 0x5ABF98F4
               ffffffff81002b9d: 45 03 53 fc          	addl	-0x4(%r11), %r10d
               ffffffff81002ba1: 74 02                	je	0xffffffff81002ba5 <save_processor_state+0x1a5>
          i -> ffffffff81002ba3: 0f 0b                	ud2
               ffffffff81002ba5: 4c 89 d8             	movq	%r11, %rax
               ffffffff81002ba8: 0f 1f 44 00 08       	nopl	0x8(%rax,%rax)
        i+3 -> ffffffff81002bad: 41 ff e3             	jmpq	*%r11
        """
        if "ud2" in vmlinux_disas[i]\
            and ("callq\t" in vmlinux_disas[i+3] or "jmpq\t" in vmlinux_disas[i+3]) \
            and "*%r" in vmlinux_disas[i+3]:

            caller_addr = vmlinux_disas[i+3].split(":")[0]
            if ("mov" not in vmlinux_disas[i-3]):
                print("Error: no mov found before ud2: ")
                print(f" NOT EXPECTED -> {vmlinux_disas[i-3]}")
                print(f"                 {vmlinux_disas[i-2]}")
                print(f"                 {vmlinux_disas[i-1]}")
                print(f"          UD2 -> {vmlinux_disas[i]}")
                print(f"                 {vmlinux_disas[i+1]}")
                print(f"                 {vmlinux_disas[i+2]}")
                print(f"                 {vmlinux_disas[i+3]}")
                exit(1)

            funchash = vmlinux_disas[i-3].split()[-6].split(",")[0].replace("$0x", "")

            #
            # Converting caller hash to callee hash by negating it
            #

            # funchashint = int("-"+funchash, 16)
            # funchashneg = hex(funchashint & 2**32-1).replace("0x", "")
            funchashint = int(funchash, 16)
            funchashneg = str(hex((funchashint ^ 0xffffffff) + 1)).replace("0x", "")

            if funchashneg not in funchash_to_cnt:
                # FIXME why can it happen in the first place?
                print("Caller's hash doesn't have any corresponding callee:")
                print(f"  Callee hash: {funchashneg}")
                print(f"         {vmlinux_disas[i-3]}")
                print(f"         {vmlinux_disas[i-2]}")
                print(f"         {vmlinux_disas[i-1]}")
                print(f"  UD2 -> {vmlinux_disas[i]}")
                print(f"         {vmlinux_disas[i+1]}")
                print(f"         {vmlinux_disas[i+2]}")
                print(f"         {vmlinux_disas[i+3]}")
                # FIXME should we do the below or not?
                # caller_addr_to_ec_size_and_hash[caller_addr] = 0
            else:
                caller_addr_to_ec_size_and_hash[caller_addr] = (funchash_to_cnt[funchashneg], funchashneg)
    return caller_addr_to_ec_size_and_hash

if __name__ == "__main__":

    argparser = argparse.ArgumentParser()
    argparser.add_argument("--vmlinux", default=os.path.join(
        os.environ.get("EKCFI_WORKDIR"),
        "kcfi-ebpf", "linux", "vmlinux")
    )
    argparser.add_argument("--vmlinux-disas", default=os.path.join(
        os.environ.get("EKCFI_WORKDIR"),
        "kcfi-ebpf", "analysis", "basic", "vmlinux-disas.txt")
    )
    argparser.add_argument("--build-log") # Currently not used
    argparser.add_argument("--output", default=os.path.join(
        os.environ.get("EKCFI_WORKDIR"),
        "kcfi-ebpf", "analysis", "basic", "llvm-kcfi-ec.json")
    )

    args = argparser.parse_args()

    vmlinux_path = args.vmlinux
    vmlinux_disas_file = args.vmlinux_disas
    build_log = args.build_log

    caller_addr_to_ec_size_and_hash = build_caller_addr_to_ec_size_and_hash_map(
        vmlinux_path, vmlinux_disas_file, build_log
    )

    with open(args.output, "w") as f:
        json.dump(caller_addr_to_ec_size_and_hash, f, indent=2)
