import sys
import os
import json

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

    m_callsites = parse_trace('trace_data.txt')
    #print(m_callsites)

    b1 = 0
    b5 = 0
    b100 = 0
    max_targets = 0

    with open('ics.json', 'r') as f:
        data = json.load(f)
        #total_callsites = len(data)
        total_callsites = 0

        for k, v in data.items():
            #if k in m_callsites:
             #   continue
            total_callsites += 1
            if int(v) > max_targets:
                max_targets = int(v)
            #print(k, v)
            if int(v) == 1:
                b1 += 1
            if int(v) <= 5:
                b5 += 1
            if int(v) > 100:
                b100 += 1

    print(total_callsites, b1)
    print('ALL: ec 1: {}, ec <5: {}, ec >100: {}'.format(b1/total_callsites, b5/total_callsites, b100/total_callsites))
    print('ALL: Max number of targets = {}'.format(max_targets))

