import sys
import os
import json

def dis_to_file(name):
    #open file and objdump file to /tmp
    if os.path.isfile(name):
        os.system("objdump -d " + name + " > /tmp/" + name.replace("/", "-"))
        return "/tmp/" + name.replace("/", "-")
    print (name, "no file found.")
    return None

def disassemble(vmlinux_path):
    data = []
    path = dis_to_file(vmlinux_path)
    with open(path) as f:
        data = f.readlines()
    data = [x.strip() for x in data]
    return data

def get_ec(data):
    ec_map = {}
    CFI = False

    for d in data:
        if "__cfi_" in d and ">:" in d:
            if CFI:
                print("Ah! this cannot be!: " + d)
                exit(1)
            CFI = True
            continue
        if CFI == True and "mov  " in d:
            funchash = d.split()[-1].split(",")[0].replace("$0x", "")
            if funchash not in ec_map:
                ec_map[funchash] = 1
            else:
                ec_map[funchash] += 1
            CFI = False
    return ec_map

def get_ec2(filename):
    ec_map = {}
    with open(filename, 'r') as fp:
        for line in fp.readlines():
            if "===***===" in line.strip():
                tokens = line.strip().split("===***===")
                for item in tokens:
                    if item.strip().startswith('0x', 0, len('0x')):
                        #print(item.strip())
                        funchash = item.strip().replace("0x", "")
                        if funchash not in ec_map:
                            ec_map[funchash] = 1
                        else:
                            ec_map[funchash] += 1

    return ec_map

def llvmcfi(vmlinux_path, hash_filepath):
    data = disassemble(vmlinux_path)

    # key: function type hash, value: count
    #ec_map = get_ec(data)
    ec_map = get_ec2(hash_filepath)

    # key: address of ud2, value: ec size
    ec = {}
    for i in range(len(data)):
        if "ud2" in data[i] and "callq " in data[i+3] and "*%r" in data[i+3]:
        #if "ud2" in data[i] and "call " in data[i+1] and "*%r" in data[i+1]:
            addr = data[i+3].split(":")[0]
            if ("mov" not in data[i-3]):
                print("Ah! :" + data[i])
                exit(1)
            funchash = data[i-3].split()[-1].split(",")[0].replace("$0x", "")
            #print(funchash)
            #funchashint = int("-"+funchash, 16)
            funchashint = int(funchash, 16)
            #print(funchashint)
            #funchashneg = hex(funchashint & 2**32-1).replace("0x", "")
            funchashneg = str(hex((funchashint ^ 0xffffffff) + 1)).replace("0x", "")
            #print(funchashneg)
            if funchashneg not in ec_map:
                #print("Ah! not found in hash map: " + data[i])
                #exit(1)
                print(funchashneg)
                ec[addr] = 0
            else:
                ec[addr] = ec_map[funchashneg]
    return ec

def parse_trace(filename):
    callsites = set()
    with open(filename, 'r') as fp:
        for line in fp.readlines():
            # print(line.strip())
            tokens = line.strip().split(',')
            if len(tokens) != 3:
                continue

            callsite = tokens[1].strip()
            # print(callsite)
            callsites.add(callsite)

    return callsites

if __name__ == "__main__":
    vmlinux_path = sys.argv[1]
    hash_path = sys.argv[2]
    trace_path = sys.argv[3]
    #ec = llvmcfi(vmlinux_path, hash_path)
    #print(json.dumps(ec, indent=2))
    #with open("ics.json", "w") as f:
     #   json.dump(ec, f, indent=2)

    m_callsites = parse_trace('trace_data.txt')
    #print(m_callsites)

    total_callsites = len(m_callsites)
    b1 = 0
    b5 = 0
    b100 = 0
    max_targets = 0

    with open('ics.json', 'r') as f:
        data = json.load(f)
        for k, v in data.items():
            if k in m_callsites:
                if int(v) > max_targets:
                    max_targets = int(v)
                #print(k, v)
                if int(v) == 1:
                    b1 += 1
                if int(v) <= 5:
                    b5 += 1
                if int(v) > 100:
                    b100 += 1

    print('ec 1: {}, ec <5: {}, ec >100: {}'.format(b1/total_callsites, b5/total_callsites, b100/total_callsites))
    print('Max number of targets = {}'.format(max_targets))

