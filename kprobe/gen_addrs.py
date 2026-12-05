import os
import subprocess
import sys

def objdump(vmlinux):
    return subprocess.run(['objdump', '-d', vmlinux], capture_output=True, check=True).stdout.decode('utf-8')

def get_cfi_address(vmlinux, opt):
    disam = objdump(vmlinux).split('\n')

    length = len(disam)

    direct = []
    indirect = []
    for i in range(length):

        l = disam[i].strip().split(':')
        if len(l) < 2:
            continue
        insn = l[1].strip()

        # get direct calls
        if 'call' in insn and ('rip' in insn and insn.startswith('ff') or insn.startswith('e8')):
            addr = int(l[0].strip(), 16)
            direct.append(addr)

        # LLVM-KCFI always have the following pattern:
        # je +0x2
        # ud2
        # call *%reg
        if i + 3 >= length:
            break;

        # This matches our pattern

        if 'je' in disam[i] and 'ud2' in disam[i + 1] and 'add' in disam[i - 1] and 'mov' in disam[i - 2]:
            if not insn.strip().startswith('74 02'):
                continue;
            indir_cf = disam[i + (3 if opt else 2)]
            assert ('call' in indir_cf or 'jmp' in indir_cf) and '*' in indir_cf
            addr = int(indir_cf.split(':')[0], 16)
            indirect.append(addr)

    return direct, indirect

def main(argv):
    opt = len(argv) == 3 and argv[2] == 'opt'
    direct, indirect = get_cfi_address(os.path.abspath(argv[1]), opt)
    print('direct', len(direct))
    print('indirect', len(indirect))
    addrs = list(map(lambda x: 'KPROBE_ADDR(%s)' % hex(x), indirect))
    addrs = sorted(set(addrs))
    with open('kprobe_addrs.inc', 'w') as output:
        output.write('\n'.join(addrs))
        output.write('\n')

if __name__ == '__main__':
    main(sys.argv)
