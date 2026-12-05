import sys

def from_oldtrace(filepath):
    callsite_cfg = {}
    cfg = {}

    file = open(filepath, 'r')

    while True:
        line = file.readline()
        if not line:
            break
        #print(line)
        if "=>" not in line:
            continue
        line = line.strip()
        callee = line.split("=>")[-1].replace(" ", "")
        caller = line.split("=>")[-2].replace(" ", "")
        parent = line.split("=>")[-3].split(":")[-1].replace(" ", "")

        key = caller
        key1 = parent + " " + caller

        if key not in cfg:
            cfg[key] = []
        if key not in callsite_cfg:
            callsite_cfg[key] = {}

        if callee not in cfg[key]:
            cfg[key].append(callee)
        if key1 not in callsite_cfg[key]:
            callsite_cfg[key][key1] = []

        if callee not in callsite_cfg[key][key1]:
            callsite_cfg[key][key1].append(callee)
    return (cfg,callsite_cfg)

def histo(cfg, callsite_cfg):
    b5 = 0
    b100 = 0

    for k,v in cfg.items():
        if len(v) < 5:
            b5 += 1
        elif len(v) > 100:
            b100 += 1

    print(cfg)
    print("ICTs: " + str(len(cfg)))
    print("<5: " + str(b5) + " >100: " + str(b100))

    b3 = 0
    b5 = 0
    bb5 = 0
    bb100 = 0
    for k,v in callsite_cfg.items():
        if len(v) < 3:
            b3 += 1
        elif len(v) > 5:
            b5 += 1
        max = 0
        for k1,v1 in callsite_cfg[k].items():
            if max < len(v1):
                max = len(v1)
        if max < 5:
            bb5 += 1
        elif max > 100:
            bb100 += 1

    print(callsite_cfg)
    print("ICTs: " + str(len(callsite_cfg)))
    print("<3: " + str(b3) + " >5: " + str(b5) + "  <5: " + str(bb5) + " >100: " + str(bb100))

def ecfromtrace(filepath):
    ec = {}
    ec_callsite = {}

    with open(filepath, 'r') as f:
        data = f.readlines()

    for line in data:
        line = line.strip()

        callee = line.split(",")[0]
        caller = line.split(",")[1]
        parent = line.split(",")[2]

        key = caller
        key1 = parent

        if key not in ec:
            ec[key] = []
        if key not in ec_callsite:
            ec_callsite[key] = {}

        if callee not in ec[key]:
            ec[key].append(callee)
        if key1 not in ec_callsite[key]:
            ec_callsite[key][key1] = []

        if callee not in ec_callsite[key][key1]:
            ec_callsite[key][key1].append(callee)

    return (ec, ec_callsite)

if __name__ == "__main__":
    data = sys.argv[1]
    ec, ec_callsite = ecfromtrace(data)

    total_targets = len(ec)
    print(total_targets)
    b1 = 0
    b5 = 0
    b100 = 0
    with open("ec.hist", "w") as f:
        for k,v in ec.items():
            #print(len(v))
            if len(v) == 1:
                b1 += 1
            if len(v) <= 5:
                b5 += 1
            if len(v) > 100:
                b100 += 1
            f.write(str(len(v)) +'\n')
    print('ec 1: {}, ec <5: {}, ec >100: {}'.format(b1/total_targets, b5/total_targets, b100/total_targets))

    b1 = 0
    b5 = 0
    b100 = 0
    with open("ec_callsite.hist", "w") as f:
        for k,v in ec_callsite.items():
            s = 0
            for _,v1 in v.items():
                if len(v1) > s:
                    s = len(v1)
            #print(s)
            if s == 1:
                b1 += 1
            if s <= 5:
                b5 += 1
            if s > 100:
                b100 += 1
            f.write(str(s) +'\n')
    print('callsite 1: {}, callsite <5: {}, callsite >100: {}'.format(b1/total_targets, b5/total_targets, b100/total_targets))
    print('{}'.format(len(ec)))
