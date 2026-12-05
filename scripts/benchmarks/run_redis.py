import os
import argparse
import asyncio
import subprocess
import time

TASKSET = 'taskset'

async def exec_redis(redis_server, redis_config, memtier, threads, set_get_ratio, port):
    redis_server_command = [TASKSET, '-c', '0', redis_server, redis_config]
    memtier_command = [TASKSET, '-c', '1-3', memtier, '-t', str(threads), '-P', 'redis', f'--ratio={set_get_ratio}', '-p', str(port)]

    proc = await asyncio.create_subprocess_exec(*redis_server_command)

    time.sleep(5)

    results = []
    for i in range(5):
        raw_result = subprocess.run(memtier_command, capture_output=True).stdout
        results.append(raw_result.decode('utf-8'))

    proc.send_signal(subprocess.signal.SIGINT)
    await proc.wait()

    return results

# Example usage: python3 ./redis.py --redis ../redis-8.2.1 --memtier ../../memtier_benchmark/memtier_benchmark
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--redis-server',   type=str,                               help='path to redis-server executable')
    parser.add_argument('--redis-config',   type=str,                               help='path to redis.conf file')
    parser.add_argument('--redis',          type=str,                               help='path to redis root directory')
    parser.add_argument('--memtier',        type=str,                               help='path to memtier_benchmark executable')
    parser.add_argument('--threads',        type=int, default=4,                    help='number of threads for memtier benchmark')
    parser.add_argument('--set-get-ratio',  type=str, default='1:1',                help='set/get ratio for memtier benchmark')
    parser.add_argument('--port',           type=int, default=6379,                 help='port number for redis server')
    parser.add_argument('--output',         type=str, default='redis_output',   help='output file to save results')
    args = parser.parse_args()

    if args.redis: # built from source
        REDIS_ROOT = os.path.realpath(args.redis)
        REDIS_SERVER = os.path.join(REDIS_ROOT, 'src/redis-server')
        REDIS_CONFIG = os.path.join(REDIS_ROOT, 'redis.conf')
    elif args.redis_server and args.redis_config: # customized
        REDIS_SERVER = os.path.realpath(args.redis_server)
        REDIS_CONFIG = os.path.realpath(args.redis_config)

    MEMTIER = os.path.realpath(args.memtier)
    OUTPUT_DIR = os.path.realpath(args.output)

    results = asyncio.run(exec_redis(REDIS_SERVER, REDIS_CONFIG, MEMTIER, args.threads, args.set_get_ratio, args.port))

    print(f'Done running redis benchmark, saving result to {OUTPUT_DIR}/redis_*.txt')
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    for i, result in enumerate(results):
        with open(f"{OUTPUT_DIR}/redis_{i}.txt", 'w') as f:
            f.truncate(0)
            f.write(result)
