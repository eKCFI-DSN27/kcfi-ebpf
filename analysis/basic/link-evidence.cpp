// Index the analyzer's entire input universe and the actual final link, not a
// sample of the functions that happened to occur in an analyzer's report.
#include <filesystem>
#include <set>
#include <string>
#include <openssl/sha.h>

#include "llvm/ADT/StringExtras.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/DebugInfo/DWARF/DWARFCompileUnit.h"
#include "llvm/DebugInfo/DWARF/DWARFContext.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/ModuleSummaryIndex.h"
#include "llvm/Object/ELFObjectFile.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"

using namespace llvm;
using namespace llvm::object;
namespace fs = std::filesystem;

static ExitOnError check("link-evidence: ");

static std::unique_ptr<MemoryBuffer> read(StringRef path) {
    return check(errorOrToExpected(MemoryBuffer::getFile(path)));
}

static std::string digest(MemoryBufferRef input) {
    // LLVM 16's SHA256 uses a 32-bit bit-count shift; vmlinux exceeds 512 MiB.
    unsigned char hash[SHA256_DIGEST_LENGTH];
    auto bytes = arrayRefFromStringRef(input.getBuffer());
    ::SHA256(bytes.data(), bytes.size(), hash);
    return toHex(ArrayRef(hash), true);
}

static std::string file(const fs::path &root, const DIFile *f) {
    if (!f || f->getFilename().empty())
        return "";
    return (root / f->getDirectory().str() / f->getFilename().str()).lexically_normal();
}

static std::string location(const fs::path &root, const DIFile *f, unsigned line) {
    auto path = file(root, f);
    return path.empty() || !line ? "" : path + ":" + std::to_string(line);
}

static StringRef debugName(const DISubprogram *sp) {
    if (!sp)
        return "";
    return sp->getLinkageName().empty() ? sp->getName() : sp->getLinkageName();
}

static json::Object scanModule(const fs::path &root, const std::string &path,
                               const ModuleSummaryIndex *index) {
    auto input = read(path);
    LLVMContext context;
    auto m = check(parseBitcodeFile(*input, context));
    // A final ThinLTO combined index is optional. Match the *input hash* as
    // well as the module path before consulting lto::thinBackend's dead flag.
    bool indexed = false;
    if (index && index->withGlobalValueDeadStripping() && index->modulePaths().count(path)) {
        auto own = check(getModuleSummaryIndex(*input));
        if (own->modulePaths().size() == 1) {
            const auto &hash = own->modulePaths().begin()->second.second;
            indexed = hash != ModuleHash{} && hash == index->getModuleHash(path);
        }
    }

    json::Array defs, other, calls, opaque;
    for (const auto &f : *m) {
        if (f.isDeclaration())
            continue;
        auto *sp = f.getSubprogram();
        auto *cu = sp ? sp->getUnit() : nullptr;
        auto kind = f.hasLocalLinkage() ? "local" : f.hasExternalLinkage() ? "strong" :
                    f.hasWeakAnyLinkage() ? "weak" : "other";
        const auto *s = indexed ? index->findSummaryInModule(f.getGUID(), path) : nullptr;
        // A non-prevailing external can still resolve to a native body. Only
        // the dead body of a private/internal definition proves no entry.
        bool dead = f.hasLocalLinkage() && s && isa<FunctionSummary>(s) &&
                    !index->isGlobalValueLive(s);
        defs.push_back(json::Array{f.getName().str(), sp ? location(root, sp->getFile(), sp->getLine()) : "",
                                   cu ? file(root, cu->getFile()) : "", kind, dead, debugName(sp).str()});
        if (f.hasFnAttribute("no-inline-line-tables"))
            opaque.push_back(json::Array{cu ? file(root, cu->getFile()) : "", debugName(sp).str()});
        for (const auto &bb : f) {
            for (const auto &i : bb) {
                auto *c = dyn_cast<CallBase>(&i);
                if (!c || !c->isIndirectCall() || c->isInlineAsm())
                    continue;
                auto &loc = c->getDebugLoc();
                auto site = loc ? location(root, loc->getFile(), loc.getLine()) : "";
                json::Value type = nullptr;
                if (auto b = c->getOperandBundle("kcfi"))
                    if (b->Inputs.size() == 1)
                        if (auto *id = dyn_cast<ConstantInt>(b->Inputs[0]))
                            type = id->getZExtValue();
                // In the normal inline pipeline an unlocated instruction in
                // a debug-bearing callee keeps its missing location. In a
                // nodebug callee it can acquire the inliner's call location.
                auto *origin = loc ? loc->getScope()->getSubprogram() : sp;
                if (site.empty() && !sp)
                    origin = nullptr;
                auto *unit = origin ? origin->getUnit() : nullptr;
                calls.push_back(json::Array{site, std::move(type), unit ? file(root, unit->getFile()) : "",
                                            debugName(origin).str()});
            }
        }
    }
    for (const auto &g : m->global_values())
        if (!isa<Function>(g) && !g.isDeclaration())
            other.push_back(g.getName().str());
    return json::Object{{"module", path}, {"sha256", digest(*input)}, {"defs", std::move(defs)},
                        {"other", std::move(other)}, {"calls", std::move(calls)}, {"opaque", std::move(opaque)}};
}

static SmallVector<DWARFDie, 4> frames(DWARFContext &dwarf, uint64_t addr) {
    SmallVector<DWARFDie, 4> frames;
    if (auto *cu = dwarf.getCompileUnitForAddress(addr))
        cu->getInlinedChainForAddress(addr, frames);
    return frames;
}

static std::string definingCU(const fs::path &root, DWARFDie fn) {
    auto origin = fn.getAttributeValueAsReferencedDie(dwarf::DW_AT_abstract_origin);
    auto *unit = (origin ? origin : fn).getDwarfUnit();
    auto *main = unit->getUnitDIE().getShortName();
    auto *dir = unit->getCompilationDir();
    return main ? (root / (dir ? dir : "") / main).lexically_normal().string() : "";
}

static size_t scanELF(const fs::path &root, const ObjectFile &elf) {
    auto dwarf = DWARFContext::create(elf);
    // References must come from loadable text/data. DWARF's own relocations
    // are not evidence that the final program bound a reference to this body.
    std::set<DataRefImpl> referenced;
    json::Array pcs;
    for (auto section : elf.sections()) {
        if (check(section.getName()) == ".kcfi_callsite_hashes") {
            auto bytes = check(section.getContents());
            if (!elf.isLittleEndian() || bytes.size() % 12)
                report_fatal_error("invalid x86 call-site sideband");
            for (size_t i = 0; i < bytes.size(); i += 12) {
                auto addr = support::endian::read64le(bytes.data() + i);
                auto id = support::endian::read32le(bytes.data() + i + 8);
                auto chain = frames(*dwarf, addr);
                auto line = dwarf->getLineInfoForAddress({addr, SectionedAddress::UndefSection},
                    DILineInfoSpecifier(DILineInfoSpecifier::FileLineInfoKind::AbsoluteFilePath));
                std::string site;
                if (line.Line && line.FileName != DILineInfo::BadString)
                    site = (root / line.FileName).lexically_normal().string() + ":" + std::to_string(line.Line);
                auto *owner = chain.empty() ? nullptr : chain.front().getName(DINameKind::LinkageName);
                pcs.push_back(json::Array{utohexstr(addr, true), id, site,
                    chain.empty() ? "" : definingCU(root, chain.front()), owner ? owner : ""});
            }
        }
        auto type = ELFSectionRef(section).getType();
        if (type != ELF::SHT_RELA && type != ELF::SHT_REL)
            continue;
        auto source = check(section.getRelocatedSection());
        if (source == elf.section_end() || !(ELFSectionRef(*source).getFlags() & ELF::SHF_ALLOC))
            continue;
        for (auto r : section.relocations()) {
            auto sym = r.getSymbol();
            if (sym != elf.symbol_end() && ELFSymbolRef(*sym).getELFType() == ELF::STT_FUNC)
                referenced.insert(sym->getRawDataRefImpl());
        }
    }
    size_t count = 0;
    json::Array other;
    for (auto symbol : elf.symbols()) {
        auto sym = ELFSymbolRef(symbol);
        auto sec = check(sym.getSection());
        auto name = check(sym.getName());
        if (sec == elf.section_end() || sym.getELFType() != ELF::STT_FUNC) {
            if (!name.empty() && sym.getBinding() != ELF::STB_LOCAL &&
                !(check(sym.getFlags()) & SymbolRef::SF_Undefined))
                other.push_back(name);
            continue;
        }
        auto addr = check(sym.getAddress());
        auto flags = ELFSectionRef(*sec).getFlags();
        bool text = (flags & ELF::SHF_ALLOC) && (flags & ELF::SHF_EXECINSTR);
        auto chain = frames(*dwarf, addr);
        DWARFDie fn = chain.empty() ? DWARFDie() : chain.back();
        std::string cu, decl, owner;
        bool external = false;
        if (text && fn && fn.getTag() == dwarf::DW_TAG_subprogram) {
            auto ranges = check(fn.getAddressRanges());
            if (llvm::any_of(ranges, [addr](const auto &r) { return r.LowPC == addr && r.HighPC > addr; })) {
                cu = definingCU(root, fn);
                auto path = fn.getDeclFile(DILineInfoSpecifier::FileLineInfoKind::AbsoluteFilePath);
                if (!path.empty() && fn.getDeclLine())
                    decl = (root / path).lexically_normal().string() + ":" +
                           std::to_string(fn.getDeclLine());
                if (auto *n = fn.getName(DINameKind::LinkageName))
                    owner = n;
                external = dwarf::toUnsigned(fn.findRecursively({dwarf::DW_AT_external}), 0) != 0;
            }
        }
        outs() << json::Value(json::Object{{"sym", json::Array{
            name, utohexstr(addr, true), cu, decl, owner, text, unsigned(sym.getBinding()),
            unsigned(sym.getOther() & 3), external, bool(referenced.count(sym.getRawDataRefImpl()))}}}) << '\n';
        ++count;
    }
    outs() << json::Value(json::Object{{"elf_other", std::move(other)}, {"pcs", std::move(pcs)}}) << '\n';
    return count;
}

int main(int argc, char **argv) {
    if (argc != 4 && argc != 5) {
        errs() << "Usage: link-evidence bc.list linux-root linked-elf [same-link-combined.index.bc]\n";
        return 2;
    }
    auto root = fs::absolute(argv[2]);
    std::unique_ptr<ModuleSummaryIndex> index;
    std::string indexHash;
    if (argc == 5) {
        auto buf = read(argv[4]);
        indexHash = digest(*buf);
        index = check(getModuleSummaryIndex(*buf));
        if (!index->withGlobalValueDeadStripping()) {
            errs() << "Not a final ThinLTO index with dead stripping enabled\n";
            return 1;
        }
    }
    auto list = read(argv[1]);
    SmallVector<StringRef> paths;
    list->getBuffer().split(paths, '\n', -1, false);
    std::set<std::string> modules;
    for (StringRef name : paths) {
        auto path = fs::absolute(name.rtrim("\r").str()).lexically_normal().string();
        if (!modules.insert(path).second) {
            errs() << "Duplicate bitcode module: " << path << '\n';
            return 1;
        }
        outs() << json::Value(scanModule(root, path, index.get())) << '\n';
    }
    auto buf = read(argv[3]);
    auto elf = check(ObjectFile::createObjectFile(*buf));
    auto *linked = dyn_cast<ELFObjectFileBase>(elf.get());
    if (modules.empty() || !linked || linked->getEType() != ELF::ET_EXEC ||
        llvm::any_of(elf->sections(), [](auto s) { return ELFSectionRef(s).getType() == ELF::SHT_DYNAMIC; })) {
        errs() << "Require a nonempty analyzer input list and statically linked executable ELF\n";
        return 1;
    }
    size_t n = scanELF(root, *elf);
    outs() << json::Value(json::Object{{"format", "ekcfi-link-v1"}, {"elf_sha256", digest(*buf)},
        {"bc_list_sha256", digest(*list)}, {"thin_index_sha256", indexHash},
        {"modules", modules.size()}, {"symbols", n}}) << '\n';
    outs().flush();
    return outs().has_error() ? 1 : 0;
}
