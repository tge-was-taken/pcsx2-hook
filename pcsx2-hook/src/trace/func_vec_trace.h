// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-3.0+

#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_set>
#include <deque>
#include <vector>

#include "pcsx2/Hooks.h"

namespace pcsx2hook {

/* Per-function I/O vectors: every listed function is hooked at entry and return, and every EE
 * load and store between the two is attributed to the calls in flight on the storing thread.
 * Needs the EE interpreter, which is the only path that reports every access. */
class FuncVecTrace {
public:
    bool isEnabled();
    void init();
    void onFrame(uint32_t frame) {
        mFrame = frame;
        if (mFile) std::fflush(mFile);
    }
    void onMem(uint32_t addr, uint64_t value, uint32_t size, bool isRead);
    void write();
    Hooks::Result onEnter(Hooks::Context& ctx);
    void onExit(Hooks::Context& ctx);

private:
    struct Func {
        uint32_t start, end;
        std::string name;
        uint64_t entries = 0, calls = 0, emitted = 0, dropped = 0;
        std::unordered_set<uint64_t> fullKeys, regKeys;
        bool snap = false;
        uint32_t snaps = 0;
        uint32_t heavy = 0;
        std::unordered_set<uint64_t> snapKeys;
    };
    struct Access {
        uint32_t addr, size, pc;
        bool isRead;
        bool oldKnown;
        uint8_t value[16];
        uint8_t old[16];
    };
    struct Call {
        int fn;
        uint32_t pc, ra, sp, frame;
        uint64_t gpr[8];
        uint32_t fpr[8];
        uint32_t stack[4];
        int chain;
        uint64_t logStart;
        bool duplicate;
        bool truncated;
        int snapId;
        uint32_t maxAccesses;
    };
    struct Chain {
        std::vector<uint32_t> calls;  // indices into mCalls, innermost last
        std::deque<Access> log;
        uint64_t logBase = 0;  // absolute index of log[0]
        bool live = false;
    };

    int findFunc(uint32_t pc) const;
    int chainForEnter(uint32_t pc, uint32_t ra, uint32_t sp);
    int chainForAccess(uint32_t pc);
    int newChain();
    void compact(Chain& ch);
    void emit(const Call& c, Hooks::Context& ctx, const Chain& ch, uint64_t logEnd);
    bool readOld(uint32_t addr, uint32_t size, uint8_t* out) const;
    void initSnap(const char* listPath);
    int writeSnap(Hooks::Context& ctx, const Call& c, int id);
    void fixPending();

    std::vector<Func> mFuncs;
    std::vector<Call> mCalls;  // slot pool
    std::vector<uint32_t> mFree;
    std::vector<uint32_t> mPending;  // mirrors Hooks' return stack order
    std::vector<Chain> mChains;
    int mCurChain = -1;
    uint32_t mFrame = 0;
    uint32_t mSentinel = 0;
    uint32_t mCap = 32;
    uint32_t mMaxAccesses = 4096;
    FILE* mFile = nullptr;
    std::string mDir;
    // A 128-bit store reports only its low half, so its new value is read back on the next event.
    int mPendingWideChain = -1;
    size_t mPendingWideIndex = 0;
    // Full-memory snapshots at entry and return of listed functions: 4 KiB pages stored once by hash.
    std::string mSnapDir;
    FILE* mSnapFile = nullptr;
    uint32_t mSnapMax = 0;
    uint32_t mSnapMaxAccesses = 0;
    int mSnapCount = 0;
    std::vector<uint8_t> mSnapPrev;
    std::vector<uint64_t> mSnapHash;
    std::unordered_set<uint64_t> mSnapPages;
    uint64_t mDroppedAccesses = 0, mDroppedKernel = 0, mDroppedUnknown = 0, mVectors = 0, mTruncated = 0;
};

void funcVecMemSink(uint32_t addr, uint64_t value, uint32_t size, bool isRead);
Hooks::Result funcVecEnterHook(Hooks::Context& ctx);
void funcVecExitHook(Hooks::Context& ctx);

}  // namespace pcsx2hook
