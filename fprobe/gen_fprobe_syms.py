import subprocess
import sys

def main(argv):
    p = subprocess.run(['cat',
                        '/sys/kernel/debug/tracing/available_filter_functions'],
                       check=True, capture_output=True)
    funcs = p.stdout.decode('utf-8').strip().split('\n')
    funcs = set(filter(lambda x: not x.startswith('__ftrace_invalid_address'), funcs))
    funcs = set(filter(lambda x: not "[" in x, funcs))
    funcs = sorted(map(lambda x: 'FPROBE_SYM(%s)' % x, funcs))
    with open('fprobe.inc', 'w') as output:
        output.write('\n'.join(funcs))
        output.write('\n')

if __name__ == '__main__':
    main(sys.argv)
