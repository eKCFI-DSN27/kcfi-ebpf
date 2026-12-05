import argparse
import os
from pathlib import Path

EKCFI_WORKDIR = os.getenv("EKCFI_WORKDIR", os.path.realpath("."))
LEBENCH_DIR = Path(EKCFI_WORKDIR) / "kcfi-ebpf" / "benchmarks" / "LEBench"
REDIS_DIR = Path(EKCFI_WORKDIR) / "kcfi-ebpf" / "benchmarks" / "redis"
MEMTIER_DIR = Path(EKCFI_WORKDIR) / "kcfi-ebpf" / "benchmarks" / "memtier_benchmark"

BENCHMARK_SCRIPT_DIR = Path(EKCFI_WORKDIR) / "kcfi-ebpf" / "scripts" / "benchmarks"

BENCH_NAMES = ["lebench", "redis", "nginx"]


def bench_commands(out):
    lebench = BENCHMARK_SCRIPT_DIR / "run_lebench.sh"
    redis = BENCHMARK_SCRIPT_DIR / "run_redis.py"
    nginx = BENCHMARK_SCRIPT_DIR / "run_nginx2.sh"
    memtier_bin = MEMTIER_DIR / "memtier_benchmark"
    return {
        "lebench": f"{lebench} --lebench {LEBENCH_DIR} --output {out}/LEBench",
        "redis": f"python3 {redis} --redis {REDIS_DIR} --memtier {memtier_bin} --output {out}/Redis",
        "nginx": f"mkdir -p {out}/Nginx && {nginx} | tee {out}/Nginx/nginx_output.txt",
    }


def main():
    parser = argparse.ArgumentParser(
        description="Run the kCFI benchmark workloads. Policy loading is the "
                    "caller's job; see experiments/bench-*.sh.",
    )
    parser.add_argument("-b", "--benchmarks", nargs="+", default=BENCH_NAMES,
                        choices=BENCH_NAMES, help="benchmarks to run (default: all)")
    parser.add_argument("-o", "--output-dir", type=str, required=True,
                        help="directory to write results into")
    args = parser.parse_args()

    # Only paths under kcfi-ebpf/linux/ survive VM poweroff; everything else in
    # the guest lives on a tmpfs overlay.
    output_dir = os.path.realpath(args.output_dir)
    os.makedirs(output_dir, exist_ok=True)
    print(f"Output directory: {output_dir}")

    cmds = bench_commands(output_dir)
    for bench in args.benchmarks:
        print(f"Running {bench}")
        print(cmds[bench])
        os.system(cmds[bench])
        print("")

    print(f"\nResults written under: {output_dir}")


if __name__ == "__main__":
    main()
