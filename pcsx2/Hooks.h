// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-3.0+

#pragma once

#include "common/Pcsx2Types.h"

#include <initializer_list>

struct cpuRegisters;

namespace Hooks
{
	enum class Result
	{
		Continue,
		Exit
	};

	struct Context
	{
		u32* gpr; // 128-bit stride: register n's low word is at gpr[n * 4]
		float* fpr;
		u32 pc;

		u32 &a0, &a1, &a2, &a3, &t0, &t1, &t2, &t3, &sp, &ra, &v0;

		Context(u32* g, float* f, u32 p)
			: gpr(g)
			, fpr(f)
			, pc(p)
			, a0(g[4 * 4])
			, a1(g[5 * 4])
			, a2(g[6 * 4])
			, a3(g[7 * 4])
			, t0(g[8 * 4])
			, t1(g[9 * 4])
			, t2(g[10 * 4])
			, t3(g[11 * 4])
			, sp(g[29 * 4])
			, ra(g[31 * 4])
			, v0(g[2 * 4])
		{
		}

		u32& reg(int n) { return gpr[n * 4]; }
		float& freg(int n) { return fpr[n]; }

		u64 reg64(int n) const { return u64(gpr[n * 4]) | (u64(gpr[n * 4 + 1]) << 32); }
	};

	// Written raw into replay recordings: append fields, and keep the struct unpadded.
	struct CallArgs
	{
		u32 callee;
		u32 a0, a1, a2, a3, t0, t1;
		u32 ra, v0, sp;
		float f12, f13, f14, f15;
		u32 a0hi, a1hi, a2hi, a3hi;

		u64 arg64(int i) const { return u64((&a0)[i]) | (u64((&a0hi)[i]) << 32); }
	};

	using Handler = Result (*)(Context& ctx);

	using PostHandler = void (*)(Context& ctx);

	// inSyncCall: also run while the host is inside a call into the guest (CallEERaw).
	void Register(u32 pc, Handler pre, PostHandler post = nullptr, bool inSyncCall = false);
	bool IsHooked(u32 pc);

	void SetReturnSentinel(u32 addr);

	// Hooked calls awaiting a post-handler. Non-zero means the guest holds the sentinel as a
	// return address, and a savestate taken now cannot be resumed.
	size_t PendingReturns();

	// Ends the VM's current execution slice when the last pending return is taken, so a savestate
	// waiting on the CPU thread's queue runs at the one point it can be resumed from.
	void PauseWhenNoReturnsPending();

	// EE thread, inside a hook handler, non-blocking targets only (EE interrupts are masked).
	u32 CallEE(u32 pc, std::initializer_list<u32> gpr = {}, std::initializer_list<float> fpr = {});

	// The same with raw float bits, up to eight of each; $f0 at return goes to f0Bits when given.
	u32 CallEERaw(u32 pc, const u32* gpr, int ngpr, const u32* fprBits, int nfpr, u32* f0Bits);

	void SetCallMarker(u32 addr);
	bool HasCallMarker();

	using Observer = void (*)(Context& ctx);
	void SetObserver(Observer observer);

	int Dispatch();

	using DmaKickSink = void (*)(u32 chan, u32 eepc, u32 madr, u32 qwc);
	void AddDmaKickSink(DmaKickSink sink);
	void OnDmaKick(u32 chan, u32 eepc, u32 madr, u32 qwc);

	// One vertex as the GS received it, which is VU1's output: the same quantity a renderer's own
	// vertex stage computes, so the two diff directly instead of through a batch-to-draw match.
	struct GsVertexOut
	{
		float x, y;
		u32 z;
		u32 rgba;
		float s, t, q;
		u32 u, v;
		u32 fog;
	};

	struct GsDraw
	{
		u64 prim, tex0, tex1, clamp, test, alpha, frame, scissor, zbuf;
		u32 rgbaq, nverts, fog, zMin, zMax;
		u32 pabe, colclamp, fba, dthe;
		u32 dispW, dispH, dispFbp0, dispFbp1;
		// The GIF burst these primitives arrived in, or -1 when nothing counts bursts.
		s64 burst;
		float q;
		float bbox[4];
		// Call syncPixels once before readPixel: the software rasterizer draws on worker threads.
		void (*syncPixels)(const void* ctx);
		u32 (*readPixel)(const void* ctx, int x, int y);
		const void* readCtx;
		// Reads one of the nverts vertices, in the order the GS draws them.
		void (*readVertex)(const void* ctx, u32 index, GsVertexOut* out);
		const void* vertexCtx;
	};
	// A sink may suppress the batch it was just handed, so a host can reduce a frame to one draw and
	// diff it against its own without matching anything. Read and cleared by the GS immediately
	// after OnGsDraw, so it is per batch and never leaks into the next.
	void SetSkipCurrentDraw(bool skip);
	bool TakeSkipCurrentDraw();

	using Vu1UploadSink = void (*)(u32 addr, const u32* words, u32 count);
	void SetVu1UploadSink(Vu1UploadSink sink);
	void OnVu1Upload(u32 addr, const u32* words, u32 count);
	// vuMem is live VU state, valid only during the call.
	using Vu1ExecSink = void (*)(u32 pc, const u8* vuMem, u32 vuMemSize);
	void SetVu1ExecSink(Vu1ExecSink sink);
	void OnVu1Exec(u32 pc, const u8* vuMem, u32 vuMemSize);
	using Vu1JrSink = void (*)(u32 pc, u32 reg, u32 target);
	void SetVu1JrSink(Vu1JrSink sink);
	void OnVu1Jr(u32 pc, u32 reg, u32 target);

	struct Vu1Step
	{
		u32 addr;
		u32 vf[32][4];
		u32 vi[32];
		u32 acc[4];
		u32 branchTarget;
		bool branchTaken;
	};
	using Vu1StepSink = void (*)(const Vu1Step& step);
	void SetVu1StepSink(Vu1StepSink sink);
	bool HasVu1StepSink();
	void OnVu1Step(const Vu1Step& step);

	using VuInsnSink = void (*)(u32 unit, u32 pc);
	void AddVuInsnSink(VuInsnSink before, VuInsnSink after);
	bool HasVuInsnSink();
	void OnVuInsnBefore(u32 unit, u32 pc);
	void OnVuInsnAfter(u32 unit, u32 pc);
	using VuMemSink = void (*)(u32 unit, u32 addr);
	void AddVuMemSink(VuMemSink sink);
	bool HasVuMemSink();
	void OnVuMem(u32 unit, u32 addr);

	/* A batch after it has drawn, which OnGsDraw cannot be: that fires before
	 * the rasteriser runs, so a sink reading the frame buffer there reads the
	 * state the batch tested against and never the state it left. Call
	 * syncPixels once before reading, as with GsDraw: the software rasteriser
	 * draws on worker threads. */
	struct GsDrawDone
	{
		s64 burst;
		u64 frame; // the batch's own FRAME register
		u32 skipped; // the draw was suppressed, so the buffer did not change
		void (*syncPixels)(const void* ctx);
		const void* readCtx;
	};
	using GsDrawDoneSink = void (*)(const GsDrawDone& done);
	void SetGsDrawDoneSink(GsDrawDoneSink sink);
	bool HasGsDrawDoneSink();
	void OnGsDrawDone(const GsDrawDone& done);

	using GsDrawSink = void (*)(const GsDraw& draw);
	using GsVSyncSink = void (*)();
	void SetGsVSyncSink(GsVSyncSink sink);
	void OnGsVSync();
	void SetGsDrawSink(GsDrawSink sink);
	void OnGsDraw(const GsDraw& draw);

	/* Every burst the GIF receives, before it is parsed: the graphics command
	 * stream as the hardware gets it. A host emulating its own PS2 can replay
	 * these, and pcsx2hook_gs_transfer takes the same three arguments. */
	using GifTransferSink = void (*)(u32 path, const u8* data, u32 bytes);
	void SetGifTransferSink(GifTransferSink sink);
	bool HasGifTransferSink();
	void OnGifTransfer(u32 path, const u8* data, u32 bytes);

	/* Which GIF burst a GS batch's primitives arrived in.
	 *
	 * Bursts are counted where the GIF is fed, on the EE thread, and the GS
	 * consumes them later on its own, so the ordinal travels with the GS
	 * packet: pushed where the packet is queued, popped where it is handed to
	 * the GS. -1 until one has been counted, which is the case when nothing is
	 * counting them. */
	void SetGifBurst(s64 ordinal);
	void PushGsPacketBurst();
	void PopGsPacketBurst();
	s64 GetGsPacketBurst();

	/* Which burst a GS batch's own primitives arrived in, which is not the
	 * packet being transferred when the batch flushes: the GS holds vertices
	 * until a later register write dirties the state, and by then the next
	 * packet's burst has been popped. NoteGsBatchStart is called where the
	 * first primitive of a batch enters the index buffer, on the GS thread for
	 * both the GS packet and the MTVU path, and GetGsBatchBurst is what the
	 * flush stamps the batch with. */
	void NoteGsBatchStart();
	s64 GetGsBatchBurst();

	/* Which VU1 program start a path 1 burst was produced under.
	 *
	 * One packet can hold several MSCALs, and every XGKICK of the program they
	 * start is a path 1 burst, so a burst's packet does not say which of them
	 * drew it. NoteVu1Kick is called at each VU1 program start and counts from
	 * 0; GetVu1Kick is the ordinal in force. With MTVU the program runs on the
	 * VU thread and its bursts arrive after the counter has moved on, so a
	 * deferred start poisons the answer to -1 rather than letting a plausible
	 * ordinal be recorded. */
	void NoteVu1Kick(bool deferred);
	s64 GetVu1Kick();
	u64 GetVu1DeferredKicks();

	using VifTagSink = void (*)(u32 tadr, u32 id, u32 madr, u32 qwc);
	void SetVifTagSink(VifTagSink sink);
	void OnVifTag(u32 tadr, u32 id, u32 madr, u32 qwc);

	using VifCodeSink = void (*)(u32 idx, u32 codeWord);
	void SetVifCodeSink(VifCodeSink sink);
	void OnVifCode(u32 idx, u32 codeWord);

	using VifCmdBeforeSink = void (*)(u32 idx, const u32* data, u32 pass);
	using VifCmdAfterSink = void (*)(u32 idx, const u32* data, u32 consumed, bool done);
	void AddVifCmdSink(VifCmdBeforeSink before, VifCmdAfterSink after);
	bool HasVifCmdSink();
	void OnVifCmdBefore(u32 idx, const u32* data, u32 pass);
	void OnVifCmdAfter(u32 idx, const u32* data, u32 consumed, bool done);

	using SpuAdpcmSink = void (*)(const u8* block, s32 prev1In, s32 prev2In, const s16* samples,
		s32 prev1Out, s32 prev2Out);
	void SetSpuAdpcmSink(SpuAdpcmSink sink);
	bool HasSpuAdpcmSink();
	void OnSpuAdpcm(const u8* block, s32 prev1In, s32 prev2In, const s16* samples, s32 prev1Out,
		s32 prev2Out);
	/* One reverb cycle: the ten words it read with their addresses, the
	 * coefficients and downsampled input it used, and the four words it wrote
	 * plus the sample it returned. A closed case, so a replay needs no copy of
	 * the work area. */
	struct SpuReverbCase
	{
		u32 core, right, fxEnable;
		u32 cycles, startA, endA;
		u32 addr[10];
		s32 mem[10];
		s32 coef[10];
		s32 in;
		s32 same, diff, apf1, apf2, out;
	};
	/* Bit 0 noise, bit 1 pitch modulation, bit 2 a volume sweep. */
	void SetSpuForceMask(u32 mask);
	u32 SpuForceMask();

	using SpuReverbSink = void (*)(const SpuReverbCase& c);
	void SetSpuReverbSink(SpuReverbSink sink);
	bool HasSpuReverbSink();
	void OnSpuReverb(const SpuReverbCase& c);

	using SpuVoiceSink = void (*)(u32 core, u32 voice, u32 stage, s32 outL, s32 outR);
	void SetSpuVoiceSink(SpuVoiceSink sink);
	bool HasSpuVoiceSink();
	void OnSpuVoice(u32 core, u32 voice, u32 stage, s32 outL, s32 outR);
	using SpuRegWriteSink = void (*)(u32 addr, u16 value, bool after);
	using SpuRegReadSink = void (*)(u32 addr, u16 value);
	void SetSpuRegSink(SpuRegWriteSink write, SpuRegReadSink read);
	bool HasSpuRegSink();
	void OnSpuRegWrite(u32 addr, u16 value, bool after);
	void OnSpuRegRead(u32 addr, u16 value);

	enum class TimingEvent : u32
	{
		VuRunStart,
		VuSlice,
		XgkickIssue,
		XgkickChunk,
		GifTransfer,
		GsPacket,
		Path3Mask,
		DmaIrq,
		GifDma,
		VSync,
	};
	using TimingSink = void (*)(TimingEvent kind, u32 a, u32 b, u32 c);
	void SetTimingSink(TimingSink sink);
	bool HasTimingSink();
	void OnTimingEvent(TimingEvent kind, u32 a = 0, u32 b = 0, u32 c = 0);
	struct ExecBlockSlots
	{
		u64* count;
		u32* threads;
	};
	using ExecBlockRegister = ExecBlockSlots (*)(u32 startpc, u32 endpc);
	void SetExecBlockRegister(ExecBlockRegister fn);
	ExecBlockSlots ExecBlockCounter(u32 startpc, u32 endpc);

	u32* ExecThreadBit();
	void SetExecThreadBit(u32* addr);

	using InsnSink = void (*)(u32 pc, u32 code);
	void SetInsnSink(InsnSink before, InsnSink after);
	bool HasInsnSink();
	void OnInsnBefore(u32 pc, u32 code);
	void OnInsnAfter(u32 pc, u32 code);

	using SifKickSink = void (*)(u32 channel);
	void SetSifKickSink(SifKickSink sink);
	void OnSifKick(u32 channel);

	using SifTransferSink = void (*)(u32 channel, bool toEE, u32 madr, u32 qwc, const u32* words, u32 count);
	void SetSifTransferSink(SifTransferSink sink);
	void OnSifTransfer(u32 channel, bool toEE, u32 madr, u32 qwc, const u32* words, u32 count);

	using GuestMemSink = void (*)(u32 addr, u64 value, u32 size, bool isRead);
	void AddGuestMemSink(GuestMemSink sink);
	bool HasGuestMemSink();
	void OnGuestMem(u32 addr, u64 value, u32 size, bool isRead);

	void SetMemTraceSuppressed(bool on);

	using HwAccessSink = void (*)(bool iop, u32 addr, u64 value, u32 size, bool isRead);
	void SetHwAccessSink(HwAccessSink sink);
	bool HasHwAccessSink();
	void OnHwAccess(bool iop, u32 addr, u64 value, u32 size, bool isRead);

	using IopBlockRegister = ExecBlockSlots (*)(u32 startpc, u32 endpc);
	void SetIopBlockRegister(IopBlockRegister fn);
	ExecBlockSlots IopBlockCounter(u32 startpc, u32 endpc);

	using IrxImportSink = void (*)(const char* libname, u32 index, const char* funcname);
	void SetIrxImportSink(IrxImportSink sink);
	void OnIrxImport(const char* libname, u32 index, const char* funcname);

	using IopInsnSink = void (*)(u32 pc, u32 code);
	void SetIopInsnSink(IopInsnSink before, IopInsnSink after);
	bool HasIopInsnSink();
	void OnIopInsnBefore(u32 pc, u32 code);
	void OnIopInsnAfter(u32 pc, u32 code);

	using SyscallSink = void (*)(u32 num, Context& ctx);
	void SetSyscallSink(SyscallSink sink);
	void OnSyscall(u32 num);
} // namespace Hooks
