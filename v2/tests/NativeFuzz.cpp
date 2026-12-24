// Compares lifted code with the host CPU on random programs. Not a CTest: build
// the mergen_v2_native_fuzz target and run it through tests/native_fuzz.py, which
// works in parallel and restarts after a crash or a timeout.
//
//   mergen_v2_native_fuzz fuzz <first seed> <count> <modes> [--stats] [--shrink-handoffs]
//   mergen_v2_native_fuzz hex <modes> <code> [rax=<value> ...] [--host-calls]
//
// <modes> is a comma-separated list of names from modes(), or "all". A seed
// always produces the same program and inputs. A mismatch is reduced to a small
// program, which "hex" runs again. Programs cover integer code, flags, stack
// memory, branches, loops, calls and jump tables, but no SSE.
//
// Exit codes: 2 the guest addresses are taken, 3 timeout, 4 fault.
#define NOMINMAX
#include <windows.h>

#include "mergen/v2/LiftService.hpp"
#include "support/LiftedExecution.hpp"

#include <llvm/Support/TargetSelect.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace mergen::v2;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint64_t kBase = 0x140000000ULL;
constexpr std::uint32_t kTextRva = 0x1000, kTextSize = 0x8000;
constexpr std::uint32_t kDataRva = 0x9000, kDataSize = 0x1000;
constexpr std::uint64_t kEntry = kBase + kTextRva;
constexpr std::uint64_t kStack = 0x150000000ULL;
constexpr std::size_t kStackSize = 0x10000;
constexpr std::uint64_t kInitRsp = kStack + 0x8000;
constexpr std::uint64_t kStatus = 0x8D5; // CF PF AF ZF SF OF

void p16(Bytes &b, std::size_t o, std::uint16_t v) {
  std::memcpy(&b[o], &v, 2);
}
void p32(Bytes &b, std::size_t o, std::uint32_t v) {
  std::memcpy(&b[o], &v, 4);
}
void p64(Bytes &b, std::size_t o, std::uint64_t v) {
  std::memcpy(&b[o], &v, 8);
}

Bytes makeImage(const Bytes &code) {
  Bytes f(0x400 + kTextSize + kDataSize, 0);
  p16(f, 0, 0x5a4d);
  p32(f, 0x3c, 0x80);
  p32(f, 0x80, 0x4550);
  p16(f, 0x84, 0x8664);
  p16(f, 0x86, 2);
  p16(f, 0x94, 0xf0);
  p16(f, 0x96, 0x22);
  const std::size_t o = 0x98;
  p16(f, o, 0x20b);
  p32(f, o + 4, kTextSize);
  p32(f, o + 16, kTextRva);
  p32(f, o + 20, kTextRva);
  p64(f, o + 24, kBase);
  p32(f, o + 32, 0x1000);
  p32(f, o + 36, 0x200);
  p16(f, o + 40, 6);
  p16(f, o + 48, 6);
  p32(f, o + 56, 0xA000);
  p32(f, o + 60, 0x400);
  p16(f, o + 68, 3);
  p64(f, o + 72, 0x100000);
  p64(f, o + 80, 0x1000);
  p64(f, o + 88, 0x100000);
  p64(f, o + 96, 0x1000);
  p32(f, o + 108, 16);
  auto section = [&](std::size_t s, const char *name, std::uint32_t rva, std::uint32_t size,
                     std::uint32_t raw, std::uint32_t flags) {
    std::memcpy(&f[s], name, std::strlen(name));
    p32(f, s + 8, size);
    p32(f, s + 12, rva);
    p32(f, s + 16, size);
    p32(f, s + 20, raw);
    p32(f, s + 36, flags);
  };
  section(0x188, ".text", kTextRva, kTextSize, 0x400, 0x60000020);
  section(0x1b0, ".data", kDataRva, kDataSize, 0x400 + kTextSize, 0xC0000040);
  std::copy(code.begin(), code.end(), f.begin() + 0x400);
  return f;
}

// Native execution: g_enter loads every register from the state, enters the
// guest, and the guest's RET lands on g_exit, which stores them back.
std::uint8_t *g_tramp;
void (*g_enter)(GuestCpuStateV1 *);
std::uint64_t g_exit;

void buildTrampoline() {
  g_tramp = (std::uint8_t *)VirtualAlloc(nullptr, 0x2000, MEM_COMMIT | MEM_RESERVE,
                                         PAGE_EXECUTE_READWRITE);
  std::uint8_t *c = g_tramp;
  std::uint8_t *d = g_tramp + 0x1000; // 0: host rsp, 8: state, 16: entry, 24: rax
  auto b = [&](std::initializer_list<int> l) {
    for (int x : l)
      *c++ = (std::uint8_t)x;
  };
  auto rip = [&](std::initializer_list<int> l, int slot) {
    b(l);
    std::int32_t rel = (std::int32_t)(d + slot - (c + 4));
    std::memcpy(c, &rel, 4);
    c += 4;
  };
  auto state = [&](bool load, int reg, int off, int base) { // mov reg,[base+disp32] / reverse
    b({0x48 | (reg >= 8 ? 4 : 0), load ? 0x8B : 0x89, 0x80 | ((reg & 7) << 3) | base});
    std::memcpy(c, &off, 4);
    c += 4;
  };
  std::uint64_t entry = kEntry;
  std::memcpy(d + 16, &entry, 8);
  b({0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57});
  rip({0x48, 0x89, 0x25}, 0);
  rip({0x48, 0x89, 0x0D}, 8);
  b({0xFF, 0xB1});
  int off = 136;
  std::memcpy(c, &off, 4);
  c += 4; // push [rcx+136]
  b({0x9D});
  for (int r = 0; r < 16; ++r)
    if (r != 1)
      state(true, r, r * 8, 1);
  state(true, 1, 8, 1);
  rip({0xFF, 0x25}, 16);
  g_exit = (std::uint64_t)c;
  rip({0x48, 0x89, 0x05}, 24);
  rip({0x48, 0x8B, 0x05}, 8);
  for (int r = 1; r < 16; ++r)
    state(false, r, r * 8, 0);
  rip({0x48, 0x8B, 0x25}, 0);
  b({0x9C, 0x59});
  state(false, 1, 136, 0);
  rip({0x48, 0x8B, 0x0D}, 24);
  state(false, 1, 0, 0);
  b({0xFC, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3});
  g_enter = (void (*)(GuestCpuStateV1 *))g_tramp;
}

// Lifting, compiling and running each get a deadline.
std::atomic<long long> g_deadline{0};
std::string g_phase;
long long nowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}
void arm(const std::string &phase, int ms) {
  g_phase = phase;
  g_deadline = nowMs() + ms;
}
void disarm() {
  g_deadline = 0;
}
void watch() {
  while (true) {
    Sleep(50);
    const long long deadline = g_deadline;
    if (deadline != 0 && nowMs() > deadline) {
      std::printf("  TIMEOUT during %s\n", g_phase.c_str());
      TerminateProcess(GetCurrentProcess(), 3);
    }
  }
}
LONG WINAPI onFault(EXCEPTION_POINTERS *e) {
  const auto code = e->ExceptionRecord->ExceptionCode;
  // C++ exceptions, thread names and informational codes are not faults.
  if (code == 0xE06D7363 || code == 0x406D1388 || code < 0x80000000) {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  std::printf("  FAULT %08lx during %s\n", code, g_phase.c_str());
  TerminateProcess(GetCurrentProcess(), 4);
  return EXCEPTION_CONTINUE_SEARCH;
}

std::uint32_t rd(void *, std::uint64_t a, std::uint32_t n, std::uint64_t *v) {
  *v = 0;
  std::memcpy(v, (void *)a, n);
  return 0;
}
std::uint32_t wr(void *, std::uint64_t a, std::uint32_t n, std::uint64_t v) {
  std::memcpy((void *)a, &v, n);
  return 0;
}
std::uint32_t rd128(void *, std::uint64_t a, std::uint8_t *v) {
  std::memcpy(v, (void *)a, 16);
  return 0;
}
std::uint32_t wr128(void *, std::uint64_t a, const std::uint8_t *v) {
  std::memcpy((void *)a, v, 16);
  return 0;
}

struct Mode {
  const char *name;
  LiftOptions options;
};
// "plain" switches off the automatic recovery retry, "recover" asks for
// recovery explicitly, and "flat" accesses guest memory directly.
std::vector<Mode> modes(const std::string &pick) {
  std::vector<Mode> all;
  for (const bool flat : {false, true}) {
    LiftOptions o;
    o.memory = flat ? MemoryModel::Flat : MemoryModel::Callback;
    all.push_back({flat ? "guarded-flat" : "guarded", o});
    o.retry_recovery = false;
    all.push_back({flat ? "guarded-flat-plain" : "guarded-plain", o});
    o.retry_recovery = true;
    o.recover_dispatch = true;
    all.push_back({flat ? "guarded-flat-recover" : "guarded-recover", o});
    o.mode = LiftMode::Static;
    all.push_back({flat ? "static-flat-recover" : "static-recover", o});
    o.recover_dispatch = false;
    all.push_back({flat ? "static-flat" : "static", o});
    o.prefer_loops = true;
    all.push_back({flat ? "static-flat-loops" : "static-loops", o});
  }
  if (pick == "all") {
    return all;
  }
  std::vector<Mode> out;
  for (std::size_t start = 0; start <= pick.size();) {
    const std::size_t end = std::min(pick.find(',', start), pick.size());
    const std::string name = pick.substr(start, end - start);
    const auto found =
        std::find_if(all.begin(), all.end(), [&](const Mode &mode) { return name == mode.name; });
    if (found == all.end()) {
      std::printf("unknown mode '%s'; known:", name.c_str());
      for (const Mode &mode : all) {
        std::printf(" %s", mode.name);
      }
      std::puts("");
      std::exit(1);
    }
    out.push_back(*found);
    start = end + 1;
  }
  return out;
}

Bytes g_stack(kStackSize);
void resetMemory(const Bytes &code) {
  std::memset((void *)(kBase + kTextRva), 0, kTextSize);
  std::memcpy((void *)(kBase + kTextRva), code.data(), code.size());
  std::memset((void *)(kBase + kDataRva), 0, kDataSize);
  std::memcpy((void *)kStack, g_stack.data(), kStackSize);
  std::memcpy((void *)kInitRsp, &g_exit, 8);
}

struct Outcome {
  std::string kind; // ok, mismatch, handoff or refused
  std::string detail;
  double lift_ms = 0;
  std::size_t ir = 0;
};

// Lifts one program once and runs it natively and lifted on every input.
Outcome check(const Bytes &code, const Mode &mode, const std::vector<GuestCpuStateV1> &inputs,
              bool host_calls = false) {
  Outcome out;
  char text[256];
  const auto fail = [&](const char *kind) {
    out.kind = kind;
    out.detail = text;
    return out;
  };
  LiftRequest request;
  request.image = makeImage(code);
  request.entry = Va(kEntry);
  request.options = mode.options;
  request.options.host_calls = host_calls;
  arm(std::string("lift ") + mode.name, 120000);
  const auto start = std::chrono::steady_clock::now();
  auto lifted = LiftService{}.lift(std::move(request));
  out.lift_ms =
      std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
  if (!lifted) {
    disarm();
    std::snprintf(text, sizeof text, "%s", lifted.error().message.c_str());
    return fail("refused");
  }
  out.ir = lifted.value().optimized_ir.size();
  arm(std::string("compile ") + mode.name, 60000);
  auto jit = tests::support::compile(lifted.value().optimized_ir);
  disarm();
  if (!jit) {
    std::snprintf(text, sizeof text, "the lifted IR does not compile");
    return fail("mismatch");
  }
  for (std::size_t i = 0; i < inputs.size(); ++i) {
    GuestCpuStateV1 native = inputs[i], state = inputs[i];
    resetMemory(code);
    arm("native run", 5000);
    g_enter(&native);
    const Bytes stack((std::uint8_t *)kStack, (std::uint8_t *)kStack + kStackSize);
    const Bytes data((std::uint8_t *)kBase + kDataRva,
                     (std::uint8_t *)kBase + kDataRva + kDataSize);
    resetMemory(code);
    GuestMemoryV1 memory{};
    memory.read = rd;
    memory.write = wr;
    memory.read128 = rd128;
    memory.write128 = wr128;
    arm(std::string("run ") + mode.name, 5000);
    const auto exit = jit->function(&state, &memory);
    disarm();
    if (exit != static_cast<std::uint32_t>(LiftExitCode::ReturnPending)) {
      std::snprintf(text, sizeof text, "input %zu exit code %u rip %llx", i, exit,
                    (unsigned long long)state.rip);
      return fail(exit == static_cast<std::uint32_t>(LiftExitCode::ReturnTargetPending) ||
                          exit == static_cast<std::uint32_t>(LiftExitCode::IndirectTargetPending)
                      ? "handoff"
                      : "mismatch");
    }
    for (int r = 0; r < 16; ++r) {
      // The lifted function stops before its final RET.
      const std::uint64_t want = r == 4 ? native.gpr[4] - 8 : native.gpr[r];
      if (state.gpr[r] != want) {
        std::snprintf(text, sizeof text, "input %zu gpr%d native %llx lifted %llx", i, r,
                      (unsigned long long)want, (unsigned long long)state.gpr[r]);
        return fail("mismatch");
      }
    }
    if (((native.rflags ^ state.rflags) & kStatus) != 0) {
      std::snprintf(text, sizeof text, "input %zu flags native %llx lifted %llx", i,
                    (unsigned long long)(native.rflags & kStatus),
                    (unsigned long long)(state.rflags & kStatus));
      return fail("mismatch");
    }
    // Memory below RSP is dead after the return.
    for (std::size_t at = state.gpr[4] - kStack; at < kStackSize; ++at) {
      const std::uint8_t byte = ((std::uint8_t *)kStack)[at];
      if (stack[at] != byte) {
        std::snprintf(text, sizeof text, "input %zu stack rsp0%+lld native %02x lifted %02x", i,
                      (long long)(kStack + at - kInitRsp), stack[at], byte);
        return fail("mismatch");
      }
    }
    if (std::memcmp(data.data(), (void *)(kBase + kDataRva), kDataSize) != 0) {
      std::snprintf(text, sizeof text, "input %zu data section differs", i);
      return fail("mismatch");
    }
  }
  out.kind = "ok";
  return out;
}

// Random structured programs, kept as trees so that they can be reduced.
struct Node {
  enum Kind { Leaf, If, Loop, Call, Switch, PushPop } kind = Leaf;
  Bytes bytes; // Leaf code, or condition/prologue bytes.
  int cc = 0, reg = 0;
  std::vector<std::vector<Node>> kids;
};
void app(Bytes &a, const Bytes &b) {
  a.insert(a.end(), b.begin(), b.end());
}
void a32(Bytes &b, std::uint32_t v) {
  for (int i = 0; i < 4; ++i)
    b.push_back((std::uint8_t)(v >> (8 * i)));
}

Bytes emit(const std::vector<Node> &list);
Bytes emit(const Node &n) {
  Bytes o;
  switch (n.kind) {
  case Node::Leaf:
    return n.bytes;
  case Node::If: { // cond; jcc else; then; jmp end; else
    Bytes t = emit(n.kids[0]), e = emit(n.kids[1]);
    o = n.bytes;
    o.push_back(0x0F);
    o.push_back(0x80 | n.cc);
    a32(o, (std::uint32_t)t.size() + 5);
    app(o, t);
    o.push_back(0xE9);
    a32(o, (std::uint32_t)e.size());
    app(o, e);
    return o;
  }
  case Node::Loop: { // bytes sets counter reg; body; dec reg; jnz
    Bytes body = emit(n.kids[0]);
    o = n.bytes;
    app(o, body);
    o.insert(o.end(), {0x41, 0xFF, (std::uint8_t)(0xC8 | (n.reg & 7))});
    o.push_back(0x0F);
    o.push_back(0x85);
    a32(o, (std::uint32_t)-(std::int32_t)(body.size() + 9));
    return o;
  }
  case Node::Call: { // jmp over; f: body; ret; over: call f; mid; call f
    // The callee frame keeps generated [rsp+0..7f] stores off its return address.
    Bytes f{0x48, 0x81, 0xEC, 0x80, 0, 0, 0}, mid = emit(n.kids[1]);
    app(f, emit(n.kids[0]));
    app(f, {0x48, 0x81, 0xC4, 0x80, 0, 0, 0, 0xC3});
    o.push_back(0xE9);
    a32(o, (std::uint32_t)f.size());
    app(o, f);
    o.push_back(0xE8);
    a32(o, (std::uint32_t)-(std::int32_t)(f.size() + 5));
    app(o, mid);
    o.push_back(0xE8);
    a32(o, (std::uint32_t)-(std::int32_t)(f.size() + 5 + mid.size() + 5));
    return o;
  }
  case Node::Switch: { // rax/rcx clobbered; bytes masks eax to 0..3
    std::vector<Bytes> arms;
    std::size_t total = 0;
    for (auto &k : n.kids) {
      arms.push_back(emit(k));
      total += arms.back().size() + 5;
    }
    o = n.bytes;
    o.insert(o.end(), {0x48, 0x8D, 0x0D});
    a32(o, 4 + 3 + 2); // lea rcx,[rip+tbl]
    o.insert(o.end(), {0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xC8, 0xFF, 0xE0});
    std::uint32_t at = 16;
    std::size_t done = 0;
    for (auto &a : arms) {
      a32(o, at);
      at += (std::uint32_t)a.size() + 5;
    }
    for (auto &a : arms) {
      done += a.size() + 5;
      app(o, a);
      o.push_back(0xE9);
      a32(o, (std::uint32_t)(total - done));
    }
    return o;
  }
  case Node::PushPop: { // push a; body; pop b
    o = n.bytes;
    app(o, emit(n.kids[0]));
    if (n.reg >= 8)
      o.push_back(0x41);
    o.push_back(0x58 | (n.reg & 7));
    return o;
  }
  }
  return o;
}
Bytes emit(const std::vector<Node> &list) {
  Bytes o;
  for (auto &n : list)
    app(o, emit(n));
  return o;
}

struct Gen {
  std::mt19937_64 rng;
  int loops = 0, switches = 0, budget = 40;
  explicit Gen(std::uint64_t seed) : rng(seed) {}
  int r(int n) {
    return (int)(rng() % n);
  }
  int reg() {
    static const int a[] = {0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12};
    return a[r(r(3) ? 4 : 12)];
  }
  int width() {
    static const int w[] = {8, 16, 32, 64, 64, 32};
    return w[r(6)];
  }
  // op: opcode for the non-8-bit form; the 8-bit form is op-1. mem: disp or -1.
  Bytes rm(int w, Bytes op, int rg, int base, int disp, bool byte_form = true, int force = 0) {
    Bytes o;
    if (force)
      o.push_back((std::uint8_t)force);
    if (w == 16)
      o.push_back(0x66);
    int rex = (w == 64 ? 8 : 0) | (rg >= 8 ? 4 : 0) | (disp < 0 && base >= 8 ? 1 : 0);
    if (rex || (w == 8 && r(2))) {
      o.push_back((std::uint8_t)(0x40 | rex));
    } else if (w == 8 && disp < 0 && (rg >= 4 || base >= 4)) {
      (void)r(2); // Unused, but removing it would change the program of every seed.
    }
    if (w == 8 && byte_form)
      op.back() -= 1;
    app(o, op);
    if (disp < 0)
      o.push_back((std::uint8_t)(0xC0 | ((rg & 7) << 3) | (base & 7)));
    else
      o.insert(o.end(), {(std::uint8_t)(0x44 | ((rg & 7) << 3)), 0x24, (std::uint8_t)disp});
    return o;
  }
  int disp() {
    return r(3) ? 8 * r(12) : r(0x70);
  }
  Bytes alu(int w) {
    static const int ops[] = {0x01, 0x09, 0x21, 0x29, 0x31, 0x29, 0x01};
    const int op = ops[r(7)];
    switch (r(4)) {
    case 0:
      return rm(w, {(std::uint8_t)op}, reg(), reg(), -1);
    case 1:
      return rm(w, {(std::uint8_t)(op | 2)}, reg(), 0, disp()); // reg, [mem]
    case 2:
      return rm(w, {(std::uint8_t)op}, reg(), 0, disp()); // [mem], reg
    default: {
      Bytes b = rm(w, {0x81}, op >> 3, reg(), -1);
      const std::uint32_t v = r(2) ? (std::uint32_t)rng() : (std::uint32_t)r(8);
      for (int i = 0; i < (w == 64 ? 4 : w / 8); ++i)
        b.push_back((std::uint8_t)(v >> (8 * i)));
      return b;
    }
    }
  }
  Bytes cmp() {
    const int w = width();
    switch (r(4)) {
    case 0:
      return rm(w, {0x39}, reg(), reg(), -1);
    case 1:
      return rm(w, {0x85}, reg(), reg(), -1);
    case 2:
      return rm(w, {0x3B}, reg(), 0, disp());
    default: {
      Bytes b = rm(w, {0x81}, 7, reg(), -1);
      const std::uint32_t v = r(2) ? r(4) : (std::uint32_t)rng();
      for (int i = 0; i < (w == 64 ? 4 : w / 8); ++i)
        b.push_back((std::uint8_t)(v >> (8 * i)));
      return b;
    }
    }
  }
  Bytes leaf() {
    const int w = width(), w2 = w == 8 ? 32 : w;
    switch (r(22)) {
    case 0:
    case 1:
    case 2:
    case 3:
      return alu(w);
    case 4:
      return rm(w, {0x89}, reg(), reg(), -1);
    case 5:
    case 6:
      return rm(w, {0x89}, reg(), 0, disp());
    case 7:
    case 8:
      return rm(w, {0x8B}, reg(), 0, disp());
    case 9: {
      static const int s[] = {0, 1, 4, 5, 7};
      Bytes b = rm(w, {0xC1}, s[r(5)], reg(), -1);
      b.push_back((std::uint8_t)(r(4) ? r(w) : r(256)));
      return b;
    }
    case 10: {
      static const int s[] = {0, 1, 4, 5, 7};
      return rm(w, {0xD3}, s[r(5)], reg(), -1);
    }
    case 11:
      return rm(w2, {0x0F, (std::uint8_t)(r(2) ? 0xB6 : 0xBE)}, reg(), reg(), -1, false);
    case 12: {
      Bytes b = cmp();
      app(b, rm(w2, {0x0F, (std::uint8_t)(0x40 | r(16))}, reg(), reg(), -1, false));
      return b;
    }
    case 13: {
      Bytes b = cmp();
      int d = r(4);
      app(b, {0x0F, (std::uint8_t)(0x90 | r(16)), (std::uint8_t)(0xC0 | d)});
      return b;
    }
    case 14: {
      Bytes b = alu(w);
      app(b, rm(width(), {(std::uint8_t)(r(2) ? 0x11 : 0x19)}, reg(), reg(), -1));
      return b;
    }
    case 15:
      return rm(w2, {0x0F, 0xAF}, reg(), reg(), -1, false);
    case 16: {
      static const int s[] = {2, 3};
      return rm(w, {0xF7}, s[r(2)], reg(), -1);
    }
    case 17:
      return rm(w, {0xFF}, r(2), reg(), -1);
    case 18: { // symbolic stack index: and eax,3fh ; mov/op [rsp+rax]
      const int d = r(4);
      Bytes b{0x83, (std::uint8_t)(0xE0 | d), (std::uint8_t)(r(2) ? 0x3F : 0x07)};
      static const int ops[] = {0x89, 0x8B, 0x01, 0x88, 0x8A};
      const int op = ops[r(5)];
      if (r(2))
        b.push_back(0x48);
      b.insert(b.end(), {(std::uint8_t)op, (std::uint8_t)(0x04 | (r(4) << 3)),
                         (std::uint8_t)(0x04 | (d << 3))});
      return b;
    }
    case 19: {
      static const std::uint8_t op[] = {0xC1, 0xB1, 0xA3, 0xAB, 0xB3, 0xBB};
      return rm(w2, {0x0F, op[r(6)]}, reg(), reg(), -1, false);
    }
    case 20:
      return rm(w2, {0x0F, (std::uint8_t)(r(2) ? 0xA5 : 0xAD)}, reg(), reg(), -1, false).size() &&
                     w2 != 16
                 ? rm(w2, {0x0F, (std::uint8_t)(r(2) ? 0xA5 : 0xAD)}, reg(), reg(), -1, false)
                 : alu(32);
    default:
      return rm(w, {0xF7}, 4 + r(2), reg(), -1); // mul/imul rdx:rax
    }
  }
  std::vector<Node> block(int depth, int n) {
    std::vector<Node> out;
    for (int i = 0; i < n && budget > 0; ++i) {
      Node node;
      --budget;
      const int k = depth > 0 ? r(14) : 99;
      if (k == 0 || k == 1) {
        node.kind = Node::If;
        node.bytes = cmp();
        node.cc = r(16);
        node.kids = {block(depth - 1, 1 + r(3)), block(depth - 1, r(3))};
      } else if (k == 2 && loops < 3) {
        node.kind = Node::Loop;
        node.reg = 13 + loops++;
        if (r(2)) {
          node.bytes = {0x41, (std::uint8_t)(0xB8 | (node.reg & 7))};
          a32(node.bytes, 1 + r(5));
        } else {
          const int s = r(4); // mov rN d, src ; and rNd,3 ; inc rNd
          node.bytes = {0x41,
                        0x89,
                        (std::uint8_t)(0xC0 | (s << 3) | (node.reg & 7)),
                        0x41,
                        0x83,
                        (std::uint8_t)(0xE0 | (node.reg & 7)),
                        3,
                        0x41,
                        0xFF,
                        (std::uint8_t)(0xC0 | (node.reg & 7))};
        }
        node.kids = {block(depth - 1, 1 + r(4))};
        --loops;
      } else if (k == 3) {
        node.kind = Node::Call;
        node.kids = {block(depth - 1, 1 + r(4)), block(0, r(3))};
      } else if (k == 4 && switches < 2) {
        ++switches;
        node.kind = Node::Switch;
        node.bytes = {0x83, 0xE0, 0x03};
        for (int j = 0; j < 4; ++j)
          node.kids.push_back(block(depth - 1, 1 + r(2)));
      } else if (k == 5) {
        node.kind = Node::PushPop;
        const int p = reg();
        if (p >= 8)
          node.bytes.push_back(0x41);
        node.bytes.push_back((std::uint8_t)(0x50 | (p & 7)));
        node.reg = reg();
        node.kids = {block(depth - 1, 1 + r(3))};
      } else
        node.bytes = leaf();
      out.push_back(std::move(node));
    }
    return out;
  }
};

// Every program: sub rsp,200h ; body ; add rsp,200h ; cmp rax,rcx (defines all flags) ; ret
Bytes wrap(const std::vector<Node> &body) {
  Bytes o{0x48, 0x81, 0xEC, 0, 2, 0, 0};
  app(o, emit(body));
  app(o, {0x48, 0x81, 0xC4, 0, 2, 0, 0, 0x48, 0x39, 0xC8, 0xC3});
  return o;
}

std::string hex(const Bytes &b) {
  std::string s;
  char t[3];
  for (auto x : b) {
    std::snprintf(t, 3, "%02x", x);
    s += t;
  }
  return s;
}

std::vector<GuestCpuStateV1> makeInputs(std::uint64_t seed, int n) {
  std::mt19937_64 rng(seed ^ 0x9E3779B97F4A7C15ULL);
  std::vector<GuestCpuStateV1> v(n);
  for (auto &s : v) {
    s = {};
    for (auto &g : s.gpr) {
      switch (rng() % 4) {
      case 0:
        g = rng() % 5;
        break;
      case 1:
        g = (std::uint64_t)-(std::int64_t)(rng() % 4);
        break;
      case 2:
        g = 0x7fffffffULL + rng() % 3;
        break;
      default:
        g = rng();
      }
    }
    s.gpr[4] = kInitRsp;
    s.rip = kEntry;
    s.rflags = 0x202;
    s.mxcsr = 0x1F80;
  }
  return v;
}

template <class F> bool shrinkList(std::vector<Node> &root, std::vector<Node> &list, F &bad) {
  bool any = false;
  for (std::size_t i = 0; i < list.size();) {
    Node saved = list[i];
    list.erase(list.begin() + i);
    if (bad(root)) {
      any = true;
      continue;
    }
    // Replace a structure by one of its bodies.
    bool replaced = false;
    for (std::size_t k = 0; k < saved.kids.size() && !replaced; ++k) {
      auto kid = saved.kids[k];
      list.insert(list.begin() + i, kid.begin(), kid.end());
      if (!kid.empty() && bad(root)) {
        replaced = true;
        any = true;
        break;
      }
      list.erase(list.begin() + i, list.begin() + i + kid.size());
    }
    if (replaced)
      continue;
    list.insert(list.begin() + i, saved);
    for (std::size_t k = 0; k < list[i].kids.size(); ++k)
      any |= shrinkList(root, list[i].kids[k], bad);
    ++i;
  }
  return any;
}

int fuzz(std::uint64_t first, int count, const std::vector<Mode> &picked, bool stats,
         bool shrink_handoffs) {
  std::map<std::string, int> tally;
  for (std::uint64_t seed = first; seed < first + count; ++seed) {
    Gen gen(seed);
    const auto body = gen.block(3, 4 + gen.r(8));
    const auto inputs = makeInputs(seed, 12);
    const Bytes code = wrap(body);
    std::printf("seed %llu size %zu\n", (unsigned long long)seed, code.size());
    if (code.size() > kTextSize) {
      continue;
    }
    for (const Mode &mode : picked) {
      const Outcome outcome = check(code, mode, inputs);
      ++tally[std::string(mode.name) + ":" + outcome.kind];
      if (stats) {
        std::printf("  stat %s %.0fms ir %zu %s\n", mode.name, outcome.lift_ms, outcome.ir,
                    outcome.kind.c_str());
      }
      if (outcome.kind == "ok") {
        continue;
      }
      std::printf("  %s %s %s\n", outcome.kind.c_str(), mode.name, outcome.detail.c_str());
      if (outcome.kind != "mismatch" && !(shrink_handoffs && outcome.kind == "handoff")) {
        continue;
      }
      auto reduced = body;
      auto bad = [&](const std::vector<Node> &candidate) {
        return check(wrap(candidate), mode, inputs).kind == outcome.kind;
      };
      for (int round = 0; round < 4 && shrinkList(reduced, reduced, bad); ++round) {
      }
      std::printf("  reduced %s %s\n  %s\n", mode.name,
                  check(wrap(reduced), mode, inputs).detail.c_str(), hex(wrap(reduced)).c_str());
    }
  }
  for (const auto &[name, number] : tally) {
    std::printf("TALLY %s %d\n", name.c_str(), number);
  }
  return 0;
}

int runHex(const std::vector<Mode> &picked, const std::string &digits,
           const std::vector<std::string> &options) {
  Bytes code;
  for (std::size_t i = 0; i + 1 < digits.size(); i += 2) {
    code.push_back((std::uint8_t)std::stoi(digits.substr(i, 2), nullptr, 16));
  }
  if (code.empty() || code.size() > kTextSize) {
    std::puts("the code is empty or too long");
    return 1;
  }
  static const char *const names[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                      "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
  auto inputs = makeInputs(1, 1);
  std::fill(std::begin(inputs[0].gpr), std::end(inputs[0].gpr), 0);
  inputs[0].gpr[4] = kInitRsp;
  bool one_input = false, host_calls = false;
  for (const std::string &option : options) {
    const auto equals = option.find('=');
    const auto name = std::find(std::begin(names), std::end(names), option.substr(0, equals));
    if (option == "--host-calls") {
      host_calls = true;
    } else if (equals != std::string::npos && name != std::end(names)) {
      inputs[0].gpr[name - std::begin(names)] = std::stoull(option.substr(equals + 1), nullptr, 0);
      one_input = true;
    } else {
      std::printf("unknown option '%s'\n", option.c_str());
      return 1;
    }
  }
  if (!one_input) {
    for (const auto &input : makeInputs(1, 24)) {
      inputs.push_back(input);
    }
  }
  for (const Mode &mode : picked) {
    const Outcome outcome = check(code, mode, inputs, host_calls);
    std::printf("%-20s %-8s lift %.0fms ir %zu %s\n", mode.name, outcome.kind.c_str(),
                outcome.lift_ms, outcome.ir, outcome.detail.c_str());
  }
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  const std::vector<std::string> arguments(argv + 1, argv + argc);
  const std::vector<std::string> options(
      arguments.begin() + std::min<std::size_t>(arguments.size(), 4), arguments.end());
  const auto has = [&](const char *option) {
    return std::find(options.begin(), options.end(), option) != options.end();
  };
  const bool run_fuzz = arguments.size() >= 4 && arguments[0] == "fuzz";
  if (!run_fuzz && !(arguments.size() >= 3 && arguments[0] == "hex")) {
    std::puts("usage: mergen_v2_native_fuzz fuzz <first seed> <count> <modes> [--stats] "
              "[--shrink-handoffs]\n"
              "       mergen_v2_native_fuzz hex <modes> <code> [rax=<value> ...] [--host-calls]");
    return 1;
  }
  const auto picked = modes(arguments[run_fuzz ? 3 : 1]);
  if (VirtualAlloc((void *)kBase, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) ==
          nullptr ||
      VirtualAlloc((void *)kStack, kStackSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) ==
          nullptr) {
    std::puts("the guest addresses are taken in this process; run it again");
    return 2;
  }
  llvm::InitializeNativeTarget();
  llvm::InitializeNativeTargetAsmPrinter();
  buildTrampoline();
  AddVectoredExceptionHandler(1, onFault);
  std::thread(watch).detach();
  std::mt19937_64 fill(7);
  for (auto &byte : g_stack) {
    byte = (std::uint8_t)fill();
  }
  if (run_fuzz) {
    return fuzz(std::stoull(arguments[1]), std::stoi(arguments[2]), picked, has("--stats"),
                has("--shrink-handoffs"));
  }
  return runHex(picked, arguments[2], {arguments.begin() + 3, arguments.end()});
}
