import argparse

INPUT_FILENAME = ""
OUTPUT_FILENAME = "traces.inc"

parser = argparse.ArgumentParser()
parser.add_argument("--input", help="Input file containing trace definitions")
parser.add_argument("--output", default=OUTPUT_FILENAME, help="Output header file name")

args = parser.parse_args()
INPUT_FILENAME = args.input
OUTPUT_FILENAME = args.output

with open(INPUT_FILENAME, "r") as input_file:
    lines = input_file.readlines()

mapping = {}
for line in lines:
    line = line.strip()
    if not line or not line.startswith("ffff"):
        continue

    callee, caller, tag = line.split(",")
    if tag != "deadbeef":
        raise ValueError(f"Invalid static edge: {line}")
    mapping.setdefault(int(caller, 16), set()).add(int(callee, 16))

caller_count = len(mapping)
print(caller_count)
if not caller_count:
    raise SystemExit("No mapped call sites; not writing a policy header")
max_callees_count = max(len(callees) for callees in mapping.values())
with open(OUTPUT_FILENAME, "w") as output_file:
    output_file.write(f"#define NR_CALLERS {caller_count}\n")
    output_file.write(f"#define NR_CALLEES {max_callees_count}\n\n")
    output_file.write("static struct {\n"
                      "    unsigned long long caller;\n"
                      "    unsigned long long callees[NR_CALLEES];\n"
                      "} call_trace [NR_CALLERS] = { \n")
    
    for caller in sorted(mapping):
        output_file.write("    {\n")

        output_file.write(f"        .caller = 0x{caller:x},\n")
        output_file.write("        .callees = {\n")
        for i, callee in enumerate(sorted(mapping[caller])):
            output_file.write(f"            [{i}] = 0x{callee:x},\n")
        output_file.write("        },\n")

        output_file.write("    },\n")

    output_file.write("};\n")
