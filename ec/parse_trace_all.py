import sys
import json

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
    data = sys.argv[1]
    ec, ec_callsite = ecfromtrace(data)

    m_callsites = parse_trace('trace_data.txt')
    #print(m_callsites)

    #total_targets = len(ec)
    total_targets = 0
    b1 = 0
    b5 = 0
    b100 = 0
    max_targets = 0

    with open("ec.hist", "w") as f:
        for k,v in ec.items():
            total_targets += 1

            if len(v) > max_targets:
                max_targets = len(v)

            if len(v) == 1:
                b1 += 1
            if len(v) <= 5:
                b5 += 1
            if len(v) > 100:
                b100 += 1

            f.write(str(len(v)) +'\n')

    with open('ics.json', 'r') as f:
        data = json.load(f)
        for k, v in data.items():
            if k in m_callsites:
                continue

            total_targets += 1

            if int(v) > max_targets:
                max_targets = int(v)

            if int(v) == 1:
                b1 += 1
            if int(v) <= 5:
                b5 += 1
            if int(v) > 100:
                b100 += 1


    print('ec 1: {}, ec <5: {}, ec >100: {}'.format(b1/total_targets, b5/total_targets, b100/total_targets))
    print('Max number = {}'.format(max_targets))

    total_targets = 0
    b1 = 0
    b5 = 0
    b100 = 0
    max_targets = 0
    with open("ec_callsite.hist", "w") as f:
        for k,v in ec_callsite.items():
            total_targets += 1
            s = 0
            for _,v1 in v.items():
                if len(v1) > s:
                    s = len(v1)

            if s > max_targets:
                max_targets = s

            #print(s)
            if s == 1:
                b1 += 1
            if s <= 5:
                b5 += 1
            if s > 100:
                b100 += 1
            f.write(str(s) +'\n')

    with open('ics.json', 'r') as f:
        data = json.load(f)
        for k, v in data.items():
            if k in m_callsites:
                continue

            total_targets += 1

            if int(v) > max_targets:
                max_targets = int(v)

            if int(v) == 1:
                b1 += 1
            if int(v) <= 5:
                b5 += 1
            if int(v) > 100:
                b100 += 1

    print('callsite 1: {}, callsite <5: {}, callsite >100: {}'.format(b1/total_targets, b5/total_targets, b100/total_targets))
    print('Max number = {}'.format(max_targets))
    print('{}'.format(len(ec)))
