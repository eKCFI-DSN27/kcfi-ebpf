import numpy as np
import subprocess
import sys

def main(argv):
    if len(argv) == 2 and argv[1] == 'opt':
        subprocess.run(['./test-opt'], check=True)
    else:
        subprocess.run(['./test'], check=True)

    with open('data.txt') as data_f:
        data = data_f.readlines()

    data = list(map(lambda x: int(x.strip()), data))
    data = np.array(data)

    median = np.median(data)
    mean = np.mean(data)
    std = np.std(data)

    print("median=%.2f,\tmean=%.2f,\tstd=%.2f" % (median, mean, std))

    return 0

if __name__ == '__main__':
    exit(main(sys.argv))
