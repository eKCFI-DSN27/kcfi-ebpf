#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <llvm/Bitcode/BitcodeReader.h>
#include <llvm/IR/DebugInfoMetadata.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/MemoryBuffer.h>

namespace fs = std::filesystem;
using namespace llvm;

struct Definition {
    std::string module, sloc;
    bool local;
};

struct Candidates {
    std::vector<Definition> definitions;
    size_t declarations = 0;
};

static void fail(const std::string &message) {
    errs() << message << '\n';
    std::exit(1);
}

static size_t number(const std::string &s) {
    size_t n;
    auto end = s.data() + s.size();
    auto r = std::from_chars(s.data(), end, n);
    if (r.ec != std::errc() || r.ptr != end)
        fail("Invalid unsigned number: " + s);
    return n;
}

static void indexModule(const std::string &path, const fs::path &root,
                        std::map<std::string, Candidates> &names) {
    auto buffer = MemoryBuffer::getFile(path);
    if (!buffer)
        fail(path + ": " + buffer.getError().message());
    LLVMContext context;
    auto mod = parseBitcodeFile((*buffer)->getMemBufferRef(), context);
    if (!mod)
        fail(path + ": " + toString(mod.takeError()));
    for (const Function &f : **mod) {
        // The raw graph prints Function::getName(), not the DWARF source name.
        auto &candidates = names[f.getName().str()];
        if (f.isDeclaration()) {
            ++candidates.declarations;
            continue;
        }
        std::string sloc;
        if (auto *sp = f.getSubprogram()) {
            if (!sp->getFilename().empty() && sp->getLine()) {
                auto file = root / sp->getDirectory().str() / sp->getFilename().str();
                sloc = file.lexically_normal().string() + ":" + std::to_string(sp->getLine());
            }
        }
        candidates.definitions.push_back({path, sloc, f.hasLocalLinkage()});
    }
}

int main(int argc, char **argv) {
    if (argc != 5) {
        errs() << "Usage: " << argv[0] << " <bc.list> <linux_src_path> <callgraph> <output>\n";
        return 1;
    }
    std::ifstream modules(argv[1]), graph(argv[3]);
    if (!modules || !graph)
        fail("Cannot open bitcode list or callgraph");
    const auto root = fs::absolute(argv[2]);
    std::map<std::string, Candidates> names;
    std::set<std::string> indexed;
    std::string line;
    while (std::getline(modules, line)) {
        if (!line.empty() && indexed.insert(line).second)
            indexModule(line, root, names);
    }
    if (modules.bad() || indexed.empty())
        fail("Unreadable or empty bitcode list");

    std::error_code ec;
    raw_fd_ostream out(argv[4], ec);
    if (ec)
        fail(std::string(argv[4]) + ": " + ec.message());
    size_t records = 0, edges = 0, unresolved = 0;
    while (std::getline(graph, line)) {
        if (line.empty())
            continue;
        auto colon = line.rfind(':');
        if (colon == std::string::npos || !colon)
            fail("Invalid caller location: " + line);
        auto lineno = number(line.substr(colon + 1));
        auto file = root / line.substr(0, colon);
        json::Object record;
        record["site"] = lineno ? json::Value(file.lexically_normal().string() + ":" +
                                               std::to_string(lineno)) : json::Value(nullptr);
        record["type"] = nullptr;
        if (!std::getline(graph, line))
            fail("Missing target count");
        size_t count = number(line);
        std::map<std::string, size_t> occurrences;
        for (size_t i = 0; i < count; ++i) {
            if (!std::getline(graph, line) || line.empty())
                fail("Incomplete target list");
            ++occurrences[line];
        }
        if (std::getline(graph, line) && !line.empty())
            fail("Missing record separator or extra target: " + line);
        json::Array targets;
        for (const auto &[name, copies] : occurrences) {
            auto it = names.find(name);
            const char *error = nullptr;
            if (it == names.end() || it->second.definitions.empty()) {
                error = "missing_definition";
            } else {
                const auto &defs = it->second.definitions;
                // Each raw occurrence is a distinct Function*, possibly a declaration
                // in another TU. Only a sole external body can account for those.
                if (defs.size() != 1 || copies > 1 + it->second.declarations ||
                    (defs.front().local && it->second.declarations))
                    error = "ambiguous_definition";
            }
            if (error) {
                for (size_t i = 0; i < copies; ++i)
                    targets.push_back(json::Object{{"name", name}, {"sloc", nullptr}, {"error", error}});
                unresolved += copies;
                continue;
            }
            const auto &def = it->second.definitions.front();
            json::Object target{{"name", name}, {"module", def.module}, {"sloc", nullptr}};
            if (!def.sloc.empty())
                target["sloc"] = def.sloc;
            if (copies != 1)
                target["occurrences"] = copies;
            targets.push_back(std::move(target));
        }
        record["targets"] = std::move(targets);
        out << json::Value(std::move(record)) << '\n';
        ++records;
        edges += count;
    }
    if (graph.bad())
        fail("Error reading callgraph");
    out << json::Value(json::Object{{"records", records}, {"edges", edges}}) << '\n';
    out.close();
    if (out.has_error())
        fail(std::string(argv[4]) + ": " + out.error().message());
    errs() << "Legacy KallGraph: " << records << " records, " << edges << " targets, "
           << unresolved << " missing or ambiguous target identities\n";
}
