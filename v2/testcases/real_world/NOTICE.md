# Real-world algorithm corpus

These are small, adapted extracts of real third-party algorithms, not invented
lookalikes and not unmodified copies of entire upstream libraries. They exercise
lifting of compiled scalar C: arithmetic, rotates, byte packing, bounded loops,
and local state. Each `Lift target:` wrapper derives its inputs from one
`uint64_t` argument and returns a `uint64_t` result without needing CRT imports.
Standalone `main` functions may use the CRT and check known vectors separately.
These fixtures are not production cryptography or supported upstream APIs.

CMake builds every `.c` file at `/Od` and `/O2` when Windows and `clang-cl` are
available, preserving a separate executable, object, and linker map for each
source/configuration. `real_world_od` and `real_world_o2` reuse
`tests/RewriteSmokeTests.cpp` to compare native and lifted results for inputs
1, 2, 5, 10, and 31. The per-source
`real_world_<od|o2>_<source-stem>` CTests run the standalone vector checks.
Neither a vector check nor agreement on these inputs proves correctness for all
inputs or complete devirtualization of unrelated programs.

The verified clang-cl builds pass all eight native/lifted comparisons at both
optimization levels and all sixteen standalone vector checks. Optimized SipHash
also exercises SSE2 `PADDB`, including the compiler's vectorized message
initialization. Results may differ with compiler versions; the tests remain the
authority.

## Upstream sources and adaptations

- **`oss_siphash24.c` — SipHash-2-4.** Jean-Philippe Aumasson and Daniel J.
  Bernstein; [veorq/SipHash, commit
  `32d067603b93b47828700880649198e0bfbbcffa`](https://github.com/veorq/SipHash/blob/32d067603b93b47828700880649198e0bfbbcffa/siphash.c).
  CC0 public-domain dedication; see [LICENSE_CC0](LICENSE_CC0) and the source
  header. Adapted to 64-bit output only, returning the word rather than serialized
  bytes; tracing/assertion API and the 128-bit path are omitted. The wrapper
  derives a bounded message and key from its argument.

- **`oss_xxh64.c` — XXH64.** Yann Collet;
  [Cyan4973/xxHash v0.8.2](https://github.com/Cyan4973/xxHash/blob/v0.8.2/xxhash.h).
  BSD 2-Clause license, reproduced in full in the source header. The scalar
  `XXH64_endian_align`/`XXH64_finalize` algorithm is transcribed with explicit
  little-endian byte reads instead of platform helpers. Streaming state and
  architecture dispatch are omitted; the wrapper supplies bounded input.

- **`oss_crc32.c` and `oss_adler32.c` — zlib checksums.** Mark Adler and the
  zlib contributors; [madler/zlib v1.3.1, commit
  `51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf`](https://github.com/madler/zlib/tree/51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf),
  specifically [crc32.c](https://github.com/madler/zlib/blob/51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf/crc32.c),
  [crc32.h](https://github.com/madler/zlib/blob/51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf/crc32.h),
  and [adler32.c](https://github.com/madler/zlib/blob/51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf/adler32.c).
  The [zlib license](https://github.com/madler/zlib/blob/51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf/LICENSE)
  is reproduced in both source headers. CRC-32 retains the bytewise table and
  unrolled loop; Adler-32 retains the scalar `adler32_z` algorithm, including
  NMAX blocks. Adaptations use fixed-width types and standalone fixtures,
  omitting zlib ABI glue, checksum combining, and architecture dispatch.

- **`oss_xtea.c` — XTEA.** LibTomCrypt contributors;
  [libtom/libtomcrypt v1.18.2, commit
  `7e7eb695d581782f04b24dc444cbfde86af59853`](https://github.com/libtom/libtomcrypt/blob/7e7eb695d581782f04b24dc444cbfde86af59853/src/ciphers/xtea.c).
  The upstream [LICENSE #1 public-domain option](https://github.com/libtom/libtomcrypt/blob/7e7eb695d581782f04b24dc444cbfde86af59853/LICENSE)
  is selected and reproduced in the source. Key scheduling and block
  encryption/decryption use `uint32_t` words; framework glue is removed and the
  four-round unrolling is collapsed. The standalone checks include the
  zero-key/zero-block vector and a round trip.

- **`oss_chacha20.c` — ChaCha20.** Daniel J. Bernstein;
  [public-domain ChaCha reference, version 20080118](https://cr.yp.to/streamciphers/timings/estreambench/submissions/salsa20/chacha8/ref/chacha.c).
  The public-domain notice is retained in the source. The scalar block core
  changes the reference's eight rounds to twenty and uses the RFC 8439
  counter/nonce layout, with a folded word output in the lift wrapper rather
  than the upstream streaming API.

- **`oss_xoshiro256ss.c` — xoshiro256\*\* and SplitMix64.** David Blackman and
  Sebastiano Vigna (xoshiro256\*\*), and Sebastiano Vigna (SplitMix64);
  [xoshiro256starstar.c](https://prng.di.unimi.it/xoshiro256starstar.c)
  (SHA-256 `413bfcae1a0c9a0dc03f7de6c78106a67361dcce4dae15eef3195014d1dbe9ce`)
  and [splitmix64.c](https://prng.di.unimi.it/splitmix64.c)
  (SHA-256 `071795a8e29978a5cbd7015ce8f7d772e7ab4631e574e9102b748fe99105ff3d`).
  The upstream CC0/public-domain dedication, fallback permission, and disclaimer
  are retained in full in the source; see also [LICENSE_CC0](LICENSE_CC0).
  State is local, jump helpers are omitted, and the wrapper folds outputs from
  a SplitMix64-seeded state.

- **`oss_murmur3.c` — MurmurHash3 x64_128.** Austin Appleby;
  [aappleby/smhasher, commit
  `92cf3702fcfaadc84eb7bef59825a23e0cd84f56`](https://github.com/aappleby/smhasher/blob/92cf3702fcfaadc84eb7bef59825a23e0cd84f56/src/MurmurHash3.cpp).
  The upstream public-domain disclaimer is retained in the source. Only the
  x64_128 algorithm is adapted, with explicit little-endian loads, bounded
  seed-derived input, and a folded output; other hash variants and framework
  glue are omitted.

The notices and licenses in the source headers remain authoritative for their
respective extracts and must be retained when redistributing these fixtures.
The adaptation descriptions above distinguish this test corpus from upstream
releases; no upstream endorsement is implied.

## Actual OLLVM experiments

`testcases/obfuscation/branch_mix.c` is an unobfuscated in-house workload.
Together with this directory's CRC32 and XTEA sources, it is compiled by the
external [DreamSoule/ollvm17 17.0.6 release](https://github.com/DreamSoule/ollvm17/releases/tag/17.0.6).
The [release-tag source tree](https://github.com/DreamSoule/ollvm17/tree/5cb117671a4bc86960f009f266a114a882980eb3)
contains the actual substitution, flattening, and bogus-control-flow passes;
none of these transformations are handwritten substitutes in our fixtures.
The same OLLVM compiler and `/GS- /O1` flags build the plain control.

Obtain/extract the release compiler separately; configuring/building this
repository never downloads it or replaces the normal compiler. The tested
`OLLVM_17.0.6.zip` SHA-256 was
`095dfbdf62b86b3d905c29767421f6ba07ac642f82b840a4cd9a1327f8847b41`.
This is a locally recorded identity, not an independently authenticated
upstream checksum or proof that the binary matches the source tag. The ZIP
contains only executables. Compiler licensing is separate from these samples:
the upstream BogusControlFlow implementation contains AGPL notices; the
compiler is not vendored or linked into the lifter.

```text
cmake -S . -B build -DMERGEN_V2_OLLVM_CLANG_CL="C:/path/to/ollvm17/clang-cl.exe"
cmake --build build
ctest --test-dir build -R "^obfuscation_" --output-on-failure
```

This option defaults to empty. Clear it with
`-DMERGEN_V2_OLLVM_CLANG_CL=` to omit these experiments from the build/tests.
Each configuration has a separate `build/obfuscation_<mode>/<sample>/`
directory. CMake stages the original sources in `build/obfuscation_sources/`
for the shared harness rather than keeping duplicate source copies here.
Tests run from their respective output directories and have timeouts.

Pass controls, in addition to the common compiler flags:

- `plain`: none.
- `sub`: `-mllvm -sub -mllvm -sub_loop=1`.
- `fla`: `-mllvm -fla`.
- `bcf`: `-mllvm -bcf -mllvm -bcf_prob=100 -mllvm -bcf_loop=1`.
- `combined`: all three sets above.

The compiler uses CryptoUtils randomness for substitution/BCF. No verified
fixed-seed interface is configured; this is a repeatable experiment recipe,
not a claim of byte-identical regeneration. Preserve the generated snapshot
when comparing findings across lifter changes. A requested pass can also be
simplified by the compiler's own optimization pipeline before machine code
reaches the lifter.

The runner's optional fourth argument is the plain binary directory:
`<runner> <corpus-source-dir> <built-samples-dir> [<plain-samples-dir>]`.
For every tested input it checks obfuscated native versus plain native
return values/exception outcomes, then lifted execution versus obfuscated
native execution. It still permits the existing bounded host continuation
loop; this is not a promise of complete computation within one lift.
Per-source standalone mains check the same independent vectors/references
used by the plain samples. Target functions must not require unresolved CRT
imports, initialization, or arbitrary external services.

### Observed snapshot

All 15 standalone native sample checks passed. Differential checks use five
inputs for CRC32/XTEA and 20 for branch mix: all low-four-bit branch patterns,
31, and high-bit arithmetic boundaries. Results with default lift options:

| Mode | Branch mix | CRC32 | XTEA |
|---|---|---|---|
| Plain control | Pass | Pass | Pass |
| Substitution | Pass | Pass | Pass |
| Flattening | Pass | Pass | Pass |
| Bogus control flow | Pass | Pass | Pass |
| Combined | Pass | Pass | Pass |

All 15 snapshots also lift through the CLI with default options. The formerly
rejected variants reached `__chkstk`'s `mov r11, gs:[0x10]`; absolute GS
ModRM MOV now uses the existing explicit guest GS base and ordinary memory
callbacks. The harness maps only the read-only StackLimit slot at GS+0x10,
pointing to the bottom of its fully committed synthetic stack. Other thread
offsets remain unmapped. No host TEB is consulted, helper is intercepted,
stack probe is disabled, or rejection is treated as expected.

Execution equivalence is not obfuscation removal. The flattened branch-mix
compiler IR contains an eleven-state dispatcher. Post-O2 finite-state threading
now removes its dispatch switches and state-comparison tree, recovering direct
input-bit, value-bit, and loop-counter branches while retaining the arithmetic
loop. Its CTest checks that control no longer depends on finite-label loop PHIs;
merely lowering a switch into comparisons does not pass.

State constants can remain in required architectural stores and flag
calculations, including on fault exits. This is dispatcher recovery, not a
promise of source-identical IR or general MBA/VM deobfuscation. Unknown state
sources and unproven predicates remain runtime code. CRC32 substitution
previously produced optimized lifted IR identical to its plain control; that
alone cannot attribute simplification to the lifter rather than the compiler.

The measured CLI outputs live alongside each generated executable:
`output_no_opts.ll`, `output.ll`, `output_recovery.json`, and diagnostics.
For this run, `build/obfuscation_results.json` records source/compiler
provenance, flags, IR text metrics, and individual CLI results. These are
transient observations, not checked-in goldens or proof over all inputs.

## In-house MBA and bounded VM coverage

These are hand-written fixtures in `testcases/rewrite_smoke`, not output from
another third-party obfuscator:

- MBA: `cpp_mba_identities.cpp`, `cpp_mba_nested.cpp`,
  `cpp_mba_opaque_loop.cpp`, and `obf_opaque_mba_while.c`.
- VM: the six `vm_*_bytecode_bounded.c` cases cover stack/register machines,
  encoded opcodes, handler pointers, nested interpretation, and a patched
  bytecode immediate.

Run `ctest --test-dir build -R "^deobfuscation.*$" --output-on-failure`.
The ten native executables check independent arithmetic references. The
`deobfuscation` harness additionally compares lifted/native results on 106
deterministic inputs, including both VM iteration counts and every patched
immediate value.

MBA acceptance requires arithmetic subtraction, no expanded doubled-AND
carry terms, and no nonlinear opaque branch predicates in the explicit
Static/flat/RAX projection. VM acceptance requires an acyclic interpreter-free
CFG and complete root returns, not host-resumed execution. It runs both
ordinary Static callback memory with every output live and Static/flat/RAX;
all guest-read callbacks deliberately fail. Required writes and fault exits
are not removed.

The CLI observations are in
`build/deobfuscation_mba_vm_after/results.json`, with raw/O2 output beneath
each mode/sample directory. Those measurements are transient, not goldens.
The assumptions and limits are documented in ADR 0008 and ADR 0013; this does
not cover arbitrary runtime bytecode or arbitrary MBA expressions.
