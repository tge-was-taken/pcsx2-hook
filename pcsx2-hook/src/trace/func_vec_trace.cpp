// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-3.0+

#include "trace/func_vec_trace.h"
#include "trace/guest_memory.h"
#include "trace/hash.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>

#include "Memory.h"
#include "R5900.h"
#include "VU.h"
#include "config.h"
#include "diagnostics.h"

namespace pcsx2hook {

namespace {

bool isKernelAddr(uint32_t addr) {
    return (addr & 0x1FFFFFFFu) < 0x00100000u;
}

void appendHex(std::string& out, uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "\"%llx\"", static_cast<unsigned long long>(v));
    out += buf;
}

void appendBytes(std::string& out, const uint8_t* b, uint32_t n) {
    static const char digits[] = "0123456789abcdef";
    out += '"';
    for (uint32_t i = 0; i < n; i++) {
        out += digits[b[i] >> 4];
        out += digits[b[i] & 15];
    }
    out += '"';
}

}  // namespace

namespace {

constexpr uint32_t kSnapPage = 4096;
constexpr uint32_t kSnapBytes = Ps2MemSize::MainRam + Ps2MemSize::Scratch;

uint64_t hashPage(const uint8_t* p) {
    uint64_t h = 0xCBF29CE484222325ull;
    for (uint32_t i = 0; i < kSnapPage; i += 8) {
        uint64_t w;
        std::memcpy(&w, p + i, 8);
        h = (h ^ w) * 0x100000001B3ull;
        h ^= h >> 29;
    }
    return h;
}

void appendHex128(std::string& out, const uint32_t* w) {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "\"%08x%08x%08x%08x\"", w[3], w[2], w[1], w[0]);
    out += buf;
}

}  // namespace

void FuncVecTrace::initSnap(const char* listPath) {
    std::ifstream in(listPath);
    if (!in) {
        std::fprintf(stderr, "[fvec] cannot read snapshot list %s\n", listPath);
        return;
    }
    std::unordered_set<std::string> names;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line[0] != '#') names.insert(line.substr(0, line.find_first_of(" \t\r")));
    }
    size_t n = 0;
    for (Func& f : mFuncs) {
        if (names.count(f.name)) {
            f.snap = true;
            n++;
        }
    }
    mSnapDir = mDir + "/snap";
    std::error_code ec;
    std::filesystem::create_directories(mSnapDir + "/pages", ec);
    std::filesystem::create_directories(mSnapDir + "/idx", ec);
    mSnapFile = std::fopen((mSnapDir + "/snaps.jsonl").c_str(), "w");
    mSnapPrev.assign(kSnapBytes, 0);
    mSnapHash.assign(kSnapBytes / kSnapPage, 0);
    for (uint32_t p = 0; p < kSnapBytes / kSnapPage; p++) mSnapHash[p] = hashPage(&mSnapPrev[p * kSnapPage]);
    std::fprintf(stderr, "[fvec] snapshots for %zu of %zu listed names, at most %u per function\n", n,
                 names.size(), mSnapMax);
}

int FuncVecTrace::writeSnap(Hooks::Context& ctx, const Call& c, int id) {
    if (!mSnapFile) return -1;
    const bool post = id >= 0;
    if (!post) id = mSnapCount++;
    const uint32_t pages = kSnapBytes / kSnapPage;
    std::vector<uint64_t> idx(pages);
    for (uint32_t p = 0; p < pages; p++) {
        const uint32_t off = p * kSnapPage;
        const uint8_t* src = off < Ps2MemSize::MainRam ? &eeMem->Main[off] : &eeMem->Scratch[off - Ps2MemSize::MainRam];
        if (std::memcmp(src, &mSnapPrev[off], kSnapPage) != 0) {
            std::memcpy(&mSnapPrev[off], src, kSnapPage);
            mSnapHash[p] = hashPage(src);
        }
        const uint64_t h = mSnapHash[p];
        idx[p] = h;
        if (mSnapPages.insert(h).second) {
            char name[64];
            std::snprintf(name, sizeof(name), "/pages/%016llx", static_cast<unsigned long long>(h));
            if (FILE* g = std::fopen((mSnapDir + name).c_str(), "wb")) {
                std::fwrite(src, 1, kSnapPage, g);
                std::fclose(g);
            }
        }
    }
    char name[64];
    std::snprintf(name, sizeof(name), "/idx/%d-%s.bin", id, post ? "post" : "pre");
    if (FILE* g = std::fopen((mSnapDir + name).c_str(), "wb")) {
        std::fwrite(idx.data(), 8, idx.size(), g);
        std::fclose(g);
    }
    std::string row;
    row.reserve(8192);
    row += "{\"id\":" + std::to_string(id) + ",\"kind\":\"" + (post ? "post" : "pre") + "\",\"fn\":\"";
    row += mFuncs[c.fn].name;
    row += "\",\"pc\":";
    appendHex(row, c.pc);
    row += ",\"frame\":" + std::to_string(mFrame) + ",\"ra\":";
    appendHex(row, c.ra);
    row += ",\"sp\":";
    appendHex(row, c.sp);
    row += ",\"gpr\":[";
    for (int i = 0; i < 32; i++) {
        if (i) row += ',';
        appendHex128(row, &ctx.gpr[i * 4]);
    }
    row += "],\"hi\":";
    appendHex128(row, cpuRegs.HI.UL);
    row += ",\"lo\":";
    appendHex128(row, cpuRegs.LO.UL);
    row += ",\"sa\":";
    appendHex(row, cpuRegs.sa);
    row += ",\"fpr\":[";
    for (int i = 0; i < 32; i++) {
        if (i) row += ',';
        appendHex(row, fpuRegs.fpr[i].UL);
    }
    row += "],\"fcr31\":";
    appendHex(row, fpuRegs.fprc[31]);
    row += ",\"facc\":";
    appendHex(row, fpuRegs.ACC.UL);
    row += ",\"vf\":[";
    for (int i = 0; i < 32; i++) {
        if (i) row += ',';
        appendHex128(row, VU0.VF[i].UL);
    }
    row += "],\"vi\":[";
    for (int i = 0; i < 32; i++) {
        if (i) row += ',';
        appendHex(row, VU0.VI[i].UL);
    }
    row += "],\"vacc\":";
    appendHex128(row, VU0.ACC.UL);
    row += "}\n";
    std::fwrite(row.data(), 1, row.size(), mSnapFile);
    return id;
}

bool FuncVecTrace::isEnabled() {
    static const bool on = Config::get().getValue("PCSX2HOOK_FUNC_VECTORS") != nullptr;
    return on;
}

int FuncVecTrace::findFunc(uint32_t pc) const {
    auto it = std::upper_bound(mFuncs.begin(), mFuncs.end(), pc,
                               [](uint32_t v, const Func& f) { return v < f.start; });
    if (it == mFuncs.begin()) return -1;
    --it;
    return pc < it->end ? static_cast<int>(it - mFuncs.begin()) : -1;
}

bool FuncVecTrace::readOld(uint32_t addr, uint32_t size, uint8_t* out) const {
    if ((addr & 0xF0000000u) == 0x70000000u) {
        const uint32_t off = addr & 0x3FFFu;
        if (off + size > 0x4000u) return false;
        std::memcpy(out, &eeMem->Scratch[off], size);
        return true;
    }
    if (const void* p = readableHost(addr, size)) {
        std::memcpy(out, p, size);
        return true;
    }
    return false;
}

void FuncVecTrace::fixPending() {
    if (mPendingWideChain < 0) return;
    Chain& ch = mChains[mPendingWideChain];
    mPendingWideChain = -1;
    if (!ch.live || mPendingWideIndex < ch.logBase) return;
    const size_t i = mPendingWideIndex - ch.logBase;
    if (i >= ch.log.size()) return;
    Access& a = ch.log[i];
    readOld(a.addr, 16, a.value);
}

int FuncVecTrace::newChain() {
    for (size_t i = 0; i < mChains.size(); i++) {
        if (!mChains[i].live) {
            mChains[i].live = true;
            return static_cast<int>(i);
        }
    }
    mChains.emplace_back();
    mChains.back().live = true;
    return static_cast<int>(mChains.size() - 1);
}

int FuncVecTrace::chainForEnter(uint32_t pc, uint32_t ra, uint32_t sp) {
    (void)pc;
    auto topOf = [&](int c) -> const Call* {
        const Chain& ch = mChains[c];
        if (!ch.live || ch.calls.empty()) return nullptr;
        return &mCalls[ch.calls.back()];
    };
    if (ra == mSentinel) {
        // A tail call: the jumping function's frame is already gone, so its entry sp is ours.
        if (mCurChain >= 0) {
            if (const Call* t = topOf(mCurChain); t && t->sp == sp) return mCurChain;
        }
        for (size_t c = 0; c < mChains.size(); c++) {
            if (const Call* t = topOf(static_cast<int>(c)); t && t->sp == sp) return static_cast<int>(c);
        }
        return newChain();
    }
    if (isKernelAddr(ra)) return newChain();
    const int caller = findFunc(ra - 8);
    if (caller >= 0) {
        if (mCurChain >= 0) {
            if (const Call* t = topOf(mCurChain); t && t->fn == caller) return mCurChain;
        }
        int best = -1;
        uint32_t bestGap = 0xFFFFFFFFu;
        for (size_t c = 0; c < mChains.size(); c++) {
            const Call* t = topOf(static_cast<int>(c));
            if (!t || t->fn != caller || t->sp < sp) continue;
            if (t->sp - sp < bestGap) {
                bestGap = t->sp - sp;
                best = static_cast<int>(c);
            }
        }
        return best >= 0 ? best : newChain();
    }
    if (mCurChain >= 0) {
        if (const Call* t = topOf(mCurChain); t && t->sp >= sp && t->sp - sp < 0x10000u) return mCurChain;
    }
    return newChain();
}

int FuncVecTrace::chainForAccess(uint32_t pc) {
    if (isKernelAddr(pc)) return mCurChain;
    const int fn = findFunc(pc);
    if (fn < 0) return mCurChain;
    auto live = [&](int c) { return mChains[c].live && !mChains[c].calls.empty(); };
    if (mCurChain >= 0 && live(mCurChain) && mCalls[mChains[mCurChain].calls.back()].fn == fn)
        return mCurChain;
    for (size_t c = 0; c < mChains.size(); c++) {
        if (live(static_cast<int>(c)) && mCalls[mChains[c].calls.back()].fn == fn) return static_cast<int>(c);
    }
    // A callee returned without its post running (longjmp, thread exit), so fn is deeper.
    for (size_t c = 0; c < mChains.size(); c++) {
        if (!live(static_cast<int>(c))) continue;
        for (uint32_t slot : mChains[c].calls) {
            if (mCalls[slot].fn == fn) return static_cast<int>(c);
        }
    }
    return -1;
}

void FuncVecTrace::compact(Chain& ch) {
    const uint64_t end = ch.logBase + ch.log.size();
    uint64_t keep = end;
    for (uint32_t slot : ch.calls) {
        Call& c = mCalls[slot];
        if (c.truncated) continue;
        if (end - c.logStart > c.maxAccesses) {
            c.truncated = true;
            continue;
        }
        keep = std::min(keep, c.logStart);
    }
    if (keep <= ch.logBase) return;
    ch.log.erase(ch.log.begin(), ch.log.begin() + static_cast<ptrdiff_t>(keep - ch.logBase));
    ch.logBase = keep;
}

void FuncVecTrace::onMem(uint32_t addr, uint64_t value, uint32_t size, bool isRead) {
    fixPending();
    const uint32_t pc = cpuRegs.pc - 4;
    if (isKernelAddr(pc) && isKernelAddr(addr)) return;
    const int c = chainForAccess(pc);
    if (c < 0 || !mChains[c].live || mChains[c].calls.empty()) {
        mDroppedAccesses++;
        const int fn = findFunc(pc);
        if (fn >= 0)
            mFuncs[fn].dropped++;
        else if (isKernelAddr(pc))
            mDroppedKernel++;
        else
            mDroppedUnknown++;
        return;
    }
    mCurChain = c;
    Chain& ch = mChains[c];
    Access a;
    a.addr = addr;
    a.size = size > 16 ? 16 : size;
    a.pc = pc;
    a.isRead = isRead;
    std::memset(a.value, 0, sizeof(a.value));
    std::memcpy(a.value, &value, a.size < 8 ? a.size : 8);
    if (isRead) {
        a.oldKnown = false;
        if (a.size == 16) readOld(addr, 16, a.value);
    } else {
        a.oldKnown = readOld(addr, a.size, a.old);
    }
    ch.log.push_back(a);
    if (!isRead && a.size == 16) {
        mPendingWideChain = c;
        mPendingWideIndex = ch.logBase + ch.log.size() - 1;
    }
    if (ch.log.size() > 2 * mMaxAccesses + 1024) compact(ch);
}

Hooks::Result FuncVecTrace::onEnter(Hooks::Context& ctx) {
    fixPending();
    uint32_t slot;
    if (!mFree.empty()) {
        slot = mFree.back();
        mFree.pop_back();
    } else {
        slot = static_cast<uint32_t>(mCalls.size());
        mCalls.emplace_back();
    }
    const int chain = chainForEnter(ctx.pc, ctx.ra, ctx.sp);
    Call& c = mCalls[slot];
    c.fn = findFunc(ctx.pc);
    if (c.fn >= 0) mFuncs[c.fn].entries++;
    c.pc = ctx.pc;
    c.ra = ctx.ra;
    c.sp = ctx.sp;
    c.frame = mFrame;
    c.chain = chain;
    c.truncated = false;
    c.maxAccesses = c.fn >= 0 && mFuncs[c.fn].snap ? mSnapMaxAccesses : mMaxAccesses;
    for (int i = 0; i < 8; i++) c.gpr[i] = ctx.reg64(4 + i);
    for (int i = 0; i < 8; i++) std::memcpy(&c.fpr[i], &ctx.fpr[12 + i], 4);
    uint8_t stk[16] = {};
    readOld(ctx.sp, 16, stk);
    std::memcpy(c.stack, stk, 16);
    Chain& ch = mChains[chain];
    c.duplicate = false;
    if (ctx.ra == mSentinel && !ch.calls.empty()) {
        const Call& top = mCalls[ch.calls.back()];
        // Re-dispatch of an entry that is also a loop head in a frameless leaf.
        c.duplicate = top.pc == ctx.pc && top.sp == ctx.sp;
    }
    c.snapId = -1;
    if (!c.duplicate) {
        c.logStart = ch.logBase + ch.log.size();
        ch.calls.push_back(slot);
        if (c.fn >= 0 && mFuncs[c.fn].snap && mFuncs[c.fn].snaps < mSnapMax) {
            Func& f = mFuncs[c.fn];
            uint64_t key = 1469598103934665603ull;
            for (int i = 0; i < 8; i++) key = hashMix(key, c.gpr[i]);
            for (int i = 0; i < 8; i++) key = hashMix(key, c.fpr[i]);
            // New register arguments, or entry counts 1, 2, 4, 8, ... so repeated calls spread over the run.
            if (f.snapKeys.insert(key).second || (f.entries & (f.entries - 1)) == 0) {
                f.snaps++;
                c.snapId = writeSnap(ctx, c, -1);
            }
        }
    }
    mPending.push_back(slot);
    mCurChain = chain;
    return Hooks::Result::Continue;
}

void FuncVecTrace::onExit(Hooks::Context& ctx) {
    fixPending();
    const uint32_t sp = ctx.sp;
    size_t i = mPending.size();
    while (i-- > 0) {
        if (mCalls[mPending[i]].sp == sp) break;
    }
    if (i == static_cast<size_t>(-1)) return;
    const uint32_t slot = mPending[i];
    mPending.erase(mPending.begin() + static_cast<ptrdiff_t>(i));
    Call& c = mCalls[slot];
    if (c.duplicate) {
        mFree.push_back(slot);
        return;
    }
    if (c.snapId >= 0) writeSnap(ctx, c, c.snapId);
    Chain& ch = mChains[c.chain];
    auto it = std::find(ch.calls.begin(), ch.calls.end(), slot);
    if (it != ch.calls.end()) ch.calls.erase(it, ch.calls.end());
    const uint64_t logEnd = ch.logBase + ch.log.size();
    if (c.fn >= 0) {
        Func& f = mFuncs[c.fn];
        f.calls++;
        // Building a row walks the call's whole log, so calls past MAX_ACCESSES are only tried 16 times.
        const bool heavy = logEnd - c.logStart > mMaxAccesses;
        if (f.emitted < mCap && (!heavy || f.heavy++ < 16)) emit(c, ctx, ch, logEnd);
    }
    mFree.push_back(slot);
    if (ch.calls.empty()) {
        ch.live = false;
        ch.log.clear();
        ch.logBase = 0;
        mCurChain = -1;
    } else {
        mCurChain = c.chain;
    }
}

void FuncVecTrace::emit(const Call& c, Hooks::Context& ctx, const Chain& ch, uint64_t logEnd) {
    Func& f = mFuncs[c.fn];
    const bool truncated = c.truncated || logEnd - c.logStart > c.maxAccesses || c.logStart < ch.logBase;

    uint64_t regKey = 1469598103934665603ull;
    for (int i = 0; i < 8; i++) regKey = hashMix(hashMix(regKey, static_cast<uint32_t>(c.gpr[i])),
                                                static_cast<uint32_t>(c.gpr[i] >> 32));
    for (int i = 0; i < 8; i++) regKey = hashMix(regKey, c.fpr[i]);

    std::vector<const Access*> inputs, writes;
    uint64_t fullKey = regKey;
    if (!truncated) {
        std::unordered_set<uint32_t> written, read;
        for (uint64_t k = c.logStart; k < logEnd; k++) {
            const Access& a = ch.log[k - ch.logBase];
            if (!a.isRead) {
                for (uint32_t b = 0; b < a.size; b++) written.insert(a.addr + b);
                writes.push_back(&a);
                continue;
            }
            bool fresh = false, clobbered = false;
            for (uint32_t b = 0; b < a.size; b++) {
                if (written.count(a.addr + b)) clobbered = true;
                if (!read.count(a.addr + b)) fresh = true;
            }
            if (clobbered || !fresh) continue;
            for (uint32_t b = 0; b < a.size; b++) read.insert(a.addr + b);
            inputs.push_back(&a);
            fullKey = hashMix(fullKey, a.addr);
            for (uint32_t b = 0; b < a.size; b++) fullKey = hashMix(fullKey, a.value[b]);
        }
    }

    // Half the samples take any new input set, the rest need new register arguments.
    if (f.fullKeys.count(fullKey)) return;
    if (truncated && f.regKeys.count(regKey)) return;
    if (f.emitted >= mCap / 2 && f.regKeys.count(regKey)) return;
    f.fullKeys.insert(fullKey);
    f.regKeys.insert(regKey);
    f.emitted++;
    mVectors++;
    if (truncated) mTruncated++;

    std::string row;
    row.reserve(1024 + (inputs.size() + writes.size()) * 64);
    row += "{\"fn\":\"";
    row += f.name;
    row += "\",\"pc\":";
    appendHex(row, c.pc);
    row += ",\"frame\":";
    row += std::to_string(c.frame);
    row += ",\"ra\":";
    appendHex(row, c.ra);
    row += ",\"sp\":";
    appendHex(row, c.sp);
    row += ",\"a\":[";
    for (int i = 0; i < 8; i++) {
        if (i) row += ',';
        appendHex(row, c.gpr[i]);
    }
    row += "],\"f\":[";
    for (int i = 0; i < 8; i++) {
        if (i) row += ',';
        appendHex(row, c.fpr[i]);
    }
    row += "],\"stk\":[";
    for (int i = 0; i < 4; i++) {
        if (i) row += ',';
        appendHex(row, c.stack[i]);
    }
    uint32_t f0;
    std::memcpy(&f0, &ctx.fpr[0], 4);
    row += "],\"ret\":{\"v0\":";
    appendHex(row, ctx.reg64(2));
    row += ",\"v1\":";
    appendHex(row, ctx.reg64(3));
    row += ",\"f0\":";
    appendHex(row, f0);
    row += "}";
    if (truncated) {
        row += ",\"trunc\":true}\n";
    } else {
        row += ",\"in\":[";
        for (size_t i = 0; i < inputs.size(); i++) {
            const Access& a = *inputs[i];
            if (i) row += ',';
            row += '[';
            appendHex(row, a.addr);
            row += ',' + std::to_string(a.size) + ',';
            appendBytes(row, a.value, a.size);
            row += ']';
        }
        row += "],\"w\":[";
        for (size_t i = 0; i < writes.size(); i++) {
            const Access& a = *writes[i];
            if (i) row += ',';
            row += '[';
            appendHex(row, a.addr);
            row += ',' + std::to_string(a.size) + ',';
            if (a.oldKnown)
                appendBytes(row, a.old, a.size);
            else
                row += "null";
            row += ',';
            appendBytes(row, a.value, a.size);
            row += ',';
            appendHex(row, a.pc);
            row += ']';
        }
        row += "]}\n";
    }
    std::fwrite(row.data(), 1, row.size(), mFile);
}

void FuncVecTrace::init() {
    if (!isEnabled()) return;
    const Config& cfg = Config::get();
    if (!cfg.isSet("PCSX2HOOK_EE_INTERP") && !cfg.isSet("PCSX2HOOK_INTERP")) {
        std::fprintf(stderr, "[fvec] needs the EE interpreter (--interp ee); disabled\n");
        return;
    }
    const char* listPath = cfg.getValue("PCSX2HOOK_FUNC_VECTORS_FUNCS");
    if (!listPath) {
        std::fprintf(stderr, "[fvec] PCSX2HOOK_FUNC_VECTORS_FUNCS=<file> is required: "
                             "lines of \"0xSTART 0xEND NAME\"\n");
        return;
    }
    std::ifstream in(listPath);
    if (!in) {
        std::fprintf(stderr, "[fvec] cannot read %s\n", listPath);
        return;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ls(line);
        std::string s, e, name;
        if (!(ls >> s >> e >> name)) continue;
        Func f;
        f.start = static_cast<uint32_t>(std::strtoul(s.c_str(), nullptr, 16));
        f.end = static_cast<uint32_t>(std::strtoul(e.c_str(), nullptr, 16));
        f.name = name;
        if (f.end > f.start) mFuncs.push_back(std::move(f));
    }
    std::sort(mFuncs.begin(), mFuncs.end(), [](const Func& a, const Func& b) { return a.start < b.start; });
    mCap = static_cast<uint32_t>(cfg.getInt("PCSX2HOOK_FUNC_VECTORS_CAP", 32));
    mMaxAccesses = static_cast<uint32_t>(cfg.getInt("PCSX2HOOK_FUNC_VECTORS_MAX_ACCESSES", 4096));
    mSentinel = static_cast<uint32_t>(cfg.getInt("PCSX2HOOK_SENTINEL_BASE", 0x000FFF00));

    size_t hooked = 0, skipped = 0;
    for (const Func& f : mFuncs) {
        if (Hooks::IsHooked(f.start)) {
            skipped++;
            continue;
        }
        Hooks::Register(f.start, &funcVecEnterHook, &funcVecExitHook, true);
        hooked++;
    }
    mDir = cfg.getValue("PCSX2HOOK_FUNC_VECTORS");
    std::error_code ec;
    std::filesystem::create_directories(mDir, ec);
    mFile = std::fopen((mDir + "/vectors.jsonl").c_str(), "w");
    if (!mFile) {
        std::fprintf(stderr, "[fvec] cannot open %s/vectors.jsonl\n", mDir.c_str());
        return;
    }
    mSnapMax = static_cast<uint32_t>(cfg.getInt("PCSX2HOOK_FUNC_VECTORS_SNAP_MAX", 12));
    // Snapshot functions keep their rows whole up to this many accesses; the rest use MAX_ACCESSES.
    mSnapMaxAccesses = static_cast<uint32_t>(cfg.getInt("PCSX2HOOK_FUNC_VECTORS_SNAP_ACCESSES", 4096));
    if (const char* snapList = cfg.getValue("PCSX2HOOK_FUNC_VECTORS_SNAP")) initSnap(snapList);
    Hooks::AddGuestMemSink(&funcVecMemSink);
    std::fprintf(stderr, "[fvec] hooked %zu functions (%zu already hooked) -> %s\n", hooked, skipped,
                 mDir.c_str());
}

void FuncVecTrace::write() {
    if (mSnapFile) {
        std::fclose(mSnapFile);
        mSnapFile = nullptr;
        std::printf("[fvec] %d snapshots, %zu distinct pages\n", mSnapCount, mSnapPages.size());
    }
    if (!mFile) return;
    std::fclose(mFile);
    mFile = nullptr;
    uint64_t reached = 0;
    if (FILE* g = std::fopen((mDir + "/summary.jsonl").c_str(), "w")) {
        for (const Func& f : mFuncs) {
            if (f.entries) reached++;
            std::fprintf(g,
                         "{\"fn\":\"%s\",\"pc\":\"%x\",\"entries\":%llu,\"returns\":%llu,"
                         "\"vectors\":%llu,\"untracked_accesses\":%llu}\n",
                         f.name.c_str(), f.start, static_cast<unsigned long long>(f.entries),
                         static_cast<unsigned long long>(f.calls), static_cast<unsigned long long>(f.emitted),
                         static_cast<unsigned long long>(f.dropped));
        }
        std::fclose(g);
    }
    std::printf("[fvec] %llu functions entered, %llu vectors (%llu truncated), %llu accesses outside "
                "any tracked call (%llu by kernel code, %llu by unlisted code), frame %u\n",
                static_cast<unsigned long long>(reached), static_cast<unsigned long long>(mVectors),
                static_cast<unsigned long long>(mTruncated),
                static_cast<unsigned long long>(mDroppedAccesses),
                static_cast<unsigned long long>(mDroppedKernel),
                static_cast<unsigned long long>(mDroppedUnknown), mFrame);
}

void funcVecMemSink(uint32_t addr, uint64_t value, uint32_t size, bool isRead) {
    Diagnostics::get().getFuncVec().onMem(addr, value, size, isRead);
}

Hooks::Result funcVecEnterHook(Hooks::Context& ctx) {
    return Diagnostics::get().getFuncVec().onEnter(ctx);
}

void funcVecExitHook(Hooks::Context& ctx) {
    Diagnostics::get().getFuncVec().onExit(ctx);
}

}  // namespace pcsx2hook
