// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-3.0+

#pragma once

#include "trace/api_trace.h"
#include "trace/func_vec_trace.h"
#include "trace/draw_context.h"
#include "trace/dump_dir.h"
#include "trace/exec_trace.h"
#include "trace/gs_draws.h"
#include "trace/gs_tracker.h"
#include "trace/hw_trace.h"
#include "trace/insn_trace.h"
#include "trace/iop_trace.h"
#include "trace/sif_trace.h"
#include "trace/spu_trace.h"
#include "trace/timing_trace.h"
#include "trace/vif_cmd_trace.h"
#include "trace/vif_trace.h"
#include "trace/vu_insn_trace.h"

namespace pcsx2hook {

class Diagnostics {
public:
    static Diagnostics& get();

    DumpDir& getDumps() { return mDumps; }
    GsTracker& getGsTracker() { return mGsTracker; }
    SifTrace& getSif() { return mSif; }
    HwTrace& getHw() { return mHw; }
    ApiTrace& getApi() { return mApi; }
    FuncVecTrace& getFuncVec() { return mFuncVec; }
    IopTrace& getIop() { return mIop; }
    ExecTrace& getExec() { return mExec; }
    InsnTrace& getInsn() { return mInsn; }
    GsDraws& getGsDraws() { return mGsDraws; }
    DrawTrace& getDraws() { return mDraws; }
    VifTrace& getVif() { return mVif; }
    VuInsnTrace& getVuInsn() { return mVuInsn; }
    VifCmdTrace& getVifCmd() { return mVifCmd; }
    SpuTrace& getSpu() { return mSpu; }
    TimingTrace& getTiming() { return mTiming; }

private:
    DumpDir mDumps;
    GsTracker mGsTracker;
    SifTrace mSif;
    HwTrace mHw;
    ApiTrace mApi;
    FuncVecTrace mFuncVec;
    IopTrace mIop;
    ExecTrace mExec;
    InsnTrace mInsn;
    GsDraws mGsDraws;
    DrawTrace mDraws;
    VifTrace mVif;
    VuInsnTrace mVuInsn;
    VifCmdTrace mVifCmd;
    SpuTrace mSpu;
    TimingTrace mTiming;
};

}  // namespace pcsx2hook
