use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufWriter, Write, BufReader};
use std::io::BufRead;

extern crate clap;
use clap::Parser;

mod ksym;
use ksym::*;

/// eKCFI trace data parsing tool
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Mode of operation, either "pretty-print" or "generate-inc"
    #[arg(short, long)]
    mode: String,

    /// Path to System.map
    system_map: Option<String>,

    /// Path to trace data
    trace_data: Option<String>,

    /// Task to filter
    task: Option<String>,
}

fn pretty_print(ksyms: &Vec<Ksym>, trace_data: &str) {
    // HashMap to store result
    let mut trace_result = HashMap::new();

    // Parse tracing data
    for line in fs::read_to_string(trace_data).unwrap().lines() {
        // Line format:
        // comm-pid     [cpu] flags    time: kcfi_trace: caller => callee
        let split_line: Vec<&str> = line.split_whitespace().collect();

        // Ignore interrupts
        let flags = split_line[2];
        if flags.contains("h") || flags.contains("s") {
            continue;
        }

        // Create an entry for this task if there is not one yet
        let task = split_line[0];
        let calls = trace_result
            .entry(task.to_string())
            .or_insert(Vec::<String>::new());

        // Parse caller and callee address
        let caller_addr = u64::from_str_radix(split_line[5].trim_start_matches("0x"), 16).unwrap();
        let callee_addr = u64::from_str_radix(split_line[7].trim_start_matches("0x"), 16).unwrap();

        // Do a binary search using a dummy Ksym obj
        let caller_result = &ksyms[..].binary_search(&Ksym::new(caller_addr, KsymType::Text, ""));
        let caller = match caller_result {
            // offset = 0, we get exact index (unlikely)
            Ok(idx) => &ksyms[*idx],
            // offset != 0, we get index + 1, i.e. where this address could
            // be inserted to maintain sorting order (common case)
            Err(idx) => &ksyms[idx - 1],
        };

        // Callee addr is always exact -- one cannot call into the middle of
        // a function
        let callee_idx = *&ksyms[..]
            .binary_search(&Ksym::new(callee_addr, KsymType::Text, ""))
            .expect("Invalid callee function pointer");
        let callee = &ksyms[callee_idx];

        if caller.is_pf_handler() {
            // do_fault
            calls.push("<page fault>".to_string());
        } else if caller.is_syscall_entry() {
            // do_syscall_64
            calls.push(format!(
                "<syscall> {}",
                callee.get_name().trim_start_matches("__x64_sys_")
            ));
        } else {
            // Normal indirect calls
            calls.push(format!(
                "{}+{:#x} => {}",
                caller.get_name(),
                caller_addr - caller.get_base_addr(),
                callee.get_name()
            ));
        }
    }

    // Dump result
    for (task, calls) in &trace_result {
        for call in calls {
            println!("{}\t{}", task, call);
        }
        println!();
    }
}

fn generate_inc(trace_data: &str, _target_task: &str) {
    let mut trace_result = HashMap::new();
    let xdim: usize;
    let mut ydim: usize = 0;

    let file = match fs::File::open(trace_data) {
        Ok(file) => file,
        Err(_) => panic!("open trace_data failed"),
    };
    let reader = BufReader::new(file);

    // Parse tracing data
    //for line in fs::read_to_string(trace_data).unwrap().lines() {
    for _line in reader.lines() {
        const VERSION: u8 = 1;

        let line = _line.unwrap();
        // Line format:
        // comm-pid     [cpu] flags    time: kcfi_trace: caller => callee
        let split_line: Vec<&str> = if VERSION == 1 {
            // Seems what the README uname thing is about
            line.split_whitespace().collect()
        } else {
            line.split(",").collect()
        };

        //if split_line.len() < 9 {
        //    continue;
        //}
        //println!("{}", split_line[0]);
        //let task = split_line[0];

        //if !task.starts_with(target_task) {
        //    continue;
        //}

        // Parse caller and callee address
        let (_parent_addr, caller_addr, callee_addr) = if VERSION == 1 {
            // Seems what the README uname thing is about
            let parent_addr = 0;
            let caller_addr = u64::from_str_radix(split_line[5].trim().trim_start_matches("0x"), 16).unwrap();
            let callee_addr = u64::from_str_radix(split_line[7].trim().trim_start_matches("0x"), 16).unwrap();
            (parent_addr, caller_addr, callee_addr)
        } else {
            let parent_addr = u64::from_str_radix(split_line[2].trim().trim_start_matches("0x"), 16).unwrap();
            let caller_addr = u64::from_str_radix(split_line[1].trim().trim_start_matches("0x"), 16).unwrap();
            let callee_addr = u64::from_str_radix(split_line[0].trim().trim_start_matches("0x"), 16).unwrap();
            (parent_addr, caller_addr, callee_addr)
        };

        let entry = trace_result.entry(caller_addr).or_insert(HashSet::<u64>::new());
        entry.insert(callee_addr);
        if entry.len() > ydim {
            ydim = entry.len();
        }
    }
    xdim = trace_result.len();
    write_trace(&trace_result, ydim, xdim);
}

fn generate_inc_frommap(trace_data: &str, _target_task: &str) {
    let mut trace_result = HashMap::new();
    let xdim: usize;
    let mut ydim: usize = 0;

    let file = match fs::File::open(trace_data) {
        Ok(file) => file,
        Err(_) => panic!("open trace_data failed"),
        };
    let reader = BufReader::new(file);

    // Parse tracing data
    //for line in fs::read_to_string(trace_data).unwrap().lines() {
    for _line in reader.lines() {
        let line = _line.unwrap();
        // Line format:
        // comm-pid     [cpu] flags    time: kcfi_trace: caller => callee
        const VERSION: u8 = 1;
        let split_line: Vec<&str> = if VERSION == 1 {
            // Seems what the README uname thing is about
            line.split_whitespace().collect()
        } else {
            line.split(",").collect()
        };
        //println!("{}", split_line[2]);
        //if split_line.len() < 9 {
        //    continue;
        //}
        //println!("{}", split_line[0]);
        //let task = split_line[0];

        //if !task.starts_with(target_task) {
        //    continue;
        //}

        // Parse caller and callee address
        let (parent_addr, caller_addr, callee_addr) = if VERSION == 1 {
            // Seems what the README uname thing is about
            let parent_addr = 0;
            let caller_addr = u64::from_str_radix(split_line[5].trim().trim_start_matches("0x"), 16).unwrap();
            let callee_addr = u64::from_str_radix(split_line[7].trim().trim_start_matches("0x"), 16).unwrap();
            (parent_addr, caller_addr, callee_addr)
        } else {
            let parent_addr = u64::from_str_radix(split_line[2].trim_start_matches(" "), 16).unwrap();
            let caller_addr = u64::from_str_radix(split_line[1].trim_start_matches(" "), 16).unwrap();
            let callee_addr = u64::from_str_radix(split_line[0].trim_start_matches(" "), 16).unwrap();
            (parent_addr, caller_addr, callee_addr)
        };

        let call_info = [parent_addr.to_string(), caller_addr.to_string()].join(".");
        let entry = trace_result.entry(call_info).or_insert(HashSet::<u64>::new());
        entry.insert(callee_addr);
        if entry.len() > ydim {
            ydim = entry.len();
        }
    }
    xdim = trace_result.len();
    write_trace_parent(&trace_result, ydim, xdim);
}

fn write_trace(trace_result: &HashMap<u64,HashSet::<u64>>, ydim: usize, xdim: usize) {

    let f = fs::File::create("traces.inc").unwrap();
    {
        let mut writer = BufWriter::new(f);

        // eBPF side map definition
        writer.write(b"#ifdef __EBPF__\n\n").unwrap();

        writer.write_fmt(format_args!("#define NR_CALLEES {}\n\
            struct {{\n\
            \t__uint(type, BPF_MAP_TYPE_HASH);\n\
            \t__type(key, __u32);\n\
            \t__type(value, __u64 [NR_CALLEES]);\n\
            \t__uint(max_entries, {});\n\
            }} call_map SEC(\".maps\");\n", ydim, xdim)).unwrap();

        // Userside structure
        writer.write(b"\n#else /* !__EBPF__ */\n\n").unwrap();

        writer.write_fmt(format_args!(
            "static struct {{\n\tunsigned long long caller;\n\
            \tunsigned long long callees[{}];\n}} call_trace [{}] = {{\n", ydim, xdim)).unwrap();

        for (caller, callees) in trace_result.iter() {
            writer.write(b"\t{\n").unwrap();
            writer.write_fmt(format_args!("\t\t.caller = {:#x}ULL,\n", caller)).unwrap();
            writer.write(b"\t\t.callees = {\n").unwrap();
            for (idx, callee) in callees.iter().enumerate() {
                writer.write_fmt(format_args!("\t\t\t[{}] = {:#x}ULL,\n", idx, callee)).unwrap();
            }
            writer.write(b"\t\t},\n").unwrap();
            writer.write(b"\t},\n").unwrap();
        }

        writer.write(b"};\n").unwrap();

        writer.write(b"\n#endif /* __EBPF__ */\n").unwrap();
    }
}

fn write_trace_parent(trace_result: &HashMap<String,HashSet::<u64>>, ydim: usize, xdim: usize) {

    let f = fs::File::create("traces.callsite.inc").unwrap();
    {
        let mut writer = BufWriter::new(f);

        // eBPF side map definition
        writer.write(b"#ifdef __EBPF__\n\n").unwrap();

        writer.write_fmt(format_args!("\
            struct call_info {{\n\
            \t__u64 parent;\n\
            \t__u64 caller;\n\
            }};\n\n")).unwrap();

        writer.write_fmt(format_args!("#define NR_CALLEES {}\n\
            struct {{\n\
            \t__uint(type, BPF_MAP_TYPE_HASH);\n\
            \t__type(key, struct call_info);\n\
            \t__type(value, __u64 [NR_CALLEES]);\n\
            \t__uint(max_entries, 2048);\n\
            \t__uint(map_flags, BPF_F_RDONLY_MAPPING);\n\
            }} call_map SEC(\".maps\");\n", ydim)).unwrap();

        // Userside structure
        writer.write(b"\n#else /* !__EBPF__ */\n\n").unwrap();

        writer.write_fmt(format_args!(
            "static struct {{\n\tunsigned long long parent;\n\
            \tunsigned long long caller;\n\
            \tunsigned long long callees[{}];\n}} call_trace [{}] = {{\n", ydim, xdim)).unwrap();

        for (call_info, callees) in trace_result.iter() {
            let c: Vec<&str> = call_info.split(".").collect();
            writer.write(b"\t{\n").unwrap();
            writer.write_fmt(format_args!("\t\t.parent = {:#x}ULL,\n", c[0].parse::<u64>().unwrap())).unwrap();
            writer.write_fmt(format_args!("\t\t.caller = {:#x}ULL,\n", c[1].parse::<u64>().unwrap())).unwrap();
            writer.write(b"\t\t.callees = {\n").unwrap();
            for (idx, callee) in callees.iter().enumerate() {
                writer.write_fmt(format_args!("\t\t\t[{}] = {:#x}ULL,\n", idx, callee)).unwrap();
            }
            writer.write(b"\t\t},\n").unwrap();
            writer.write(b"\t},\n").unwrap();
        }

        writer.write(b"};\n").unwrap();

        writer.write(b"\n#endif /* __EBPF__ */\n").unwrap();
    }
}

fn main() {
    let args = Args::parse();
    let trace_data = args.trace_data.expect("expecting trace data file");

    match &args.mode[..] {
        "pretty-print" => {
            // Read System.map (kernel symbols), sorted by addresses
            let ksyms = parse_system_map(&args.system_map.expect("expecting System.map")).unwrap();
            pretty_print(&ksyms, &trace_data);
        }
        "generate-inc" => {
            let target_task = args.task.expect("expecting task name");
            generate_inc(&trace_data, &target_task);
        }
        "generate-inc-frommap" => {
            let target_task = args.task.expect("expecting task name");
            generate_inc_frommap(&trace_data, &target_task);
        }
        _ => panic!("invalid mode of operation"),
    }
}
