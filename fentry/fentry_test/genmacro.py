
f = open("/sys/kernel/debug/tracing/available_filter_functions", "r")
funcnames = f.read().splitlines()
funcnames = set(funcnames)

for fname in funcnames:
    #more than entry would mean there's module involved
    if len(fname.split(" ")) > 1:
        continue
    fname = fname.split(" ")[0]
    if "__ftrace_invalid_address__" in fname:
        continue
    print("DEFINE_FENTRY(" + fname + ")")
