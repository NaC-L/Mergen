# ADR 0004: Fail-closed completeness and resource limits

## Status

Accepted for completeness guarantees, including bounded automatic path-sensitive control-flow exploration.

## Decision

A successful lift is a completeness claim for the requested operation. The service must not return a successful result containing silently skipped instructions, guessed semantics, truncated traversal, placeholder IR, or an unreported resource-limit stop.

For a current lift, success means every reachable instruction on supported control-flow paths was decoded, semantically supported, and emitted. Direct branches and calls retain graph traversal. When indirect control flow is encountered, bounded path-sensitive lifting follows every feasible target in the proven finite target set; an indirect `JMP`/`CALL` whose target cannot be bounded executes and exits with `IndirectTargetPending` (ADR 0011). Conditional branches and `LOOP` variants add every feasible edge; calls include their fallthrough continuation. Every complete lift must contain a reachable `RET` or indirect handoff exit, and every edge must land on a valid, non-overlapping instruction boundary. Unsupported indirect control flow, malformed or truncated encodings, invalid image accesses, address overflow, emission failures, and exhaustion of any configured resource limit remain errors and produce no successful `LiftResult`.

`LiftRequest` carries `LiftLimits` with `max_instructions` and `max_bytes`, defaulting to 15,000 instruction visits and 150,000 decoded bytes. Direct-graph traversal counts unique instruction addresses; path-sensitive traversal counts each state visit, including repeated execution of an instruction address. Exceeding either limit is an error, not a partial success. A successful `LiftResult` reports `LiftStatus::Complete` and `LiftTermination::Return`. The instruction default is calibrated against the repository's protected virtualized Themida fixture: with `--static --flat --host-calls --recover-dispatch` at `0x140001000`, 13,875 visits is the first successful bound; 15,000 leaves bounded headroom without relaxing the byte limit. Protected fixtures and emitted code remain lift-only and are never executed.

Partial results, resumable lifting, unbounded execution, cancellation, and telemetry are not supported. A limit stop is never represented as an ordinary complete success.

## Rationale

Feature-by-feature expansion is unsafe if successful output can conceal an unmodelled instruction or an arbitrary stopping point. Completeness metadata makes the claim machine-readable, while explicit limits prevent malformed or adversarial inputs from turning a lift into unbounded work. Keeping errors separate from successful results preserves the existing fail-closed behavior.

## Consequences

- New instruction support requires decode, semantic, emission, and completeness coverage together.
- Reaching a limit is observable and cannot be mistaken for a completed lift.
- Callers can rely on a complete supported control-flow traversal, including feasible bounded indirect targets, not merely a single observed path.
- Status and termination fields describe complete lifts; runtime faults and pending returns are separate exit codes in ADR 0005.

The CLI defaults to guarded lifting with automatic indirect-control-flow
exploration. ADR 0013 adds the explicit `--static` assumption mode. A complete
lift atomically publishes raw `output_no_opts.ll`, optimized `output.ll`, and
`output_diagnostics.json`; decode, graph, runtime-independent semantic, or
limit failures exit with code 1 and do not publish partial artifacts. Runtime
`LiftExitCode` values are returned by generated IR to an embedding host, not
printed by the CLI.

The CLI exposes the same per-request limits as
`--max-instructions=<count>` and `--max-bytes=<count>`. Counts must be positive,
representable integers; invalid values fail before lifting. Omitting either
option retains its default. Larger limits authorize more bounded exploration,
not partial artifacts or a full-devirtualization claim.

For automated callers, `--json` and `--output-dir=<path>` change how a request
reports and where it publishes, never what is lifted. Like every option they
precede the two positionals and combine with the others; each may be given
once.

`--json` prints exactly one compact UTF-8 JSON object and a newline on stdout
and nothing on stderr. The exit code is unchanged: 0 for a publication, 1 for
any failure. It is recognized before other options are validated, so a
malformed earlier option still fails in JSON, and a leading `--json` is always
the switch (a file of that name is spelled `./--json`). A failure is
`{"schema_version":1,"status":"error","error":{"stage":…,"code":…,"address":…,"message":…}}`
with the stage, code and address of the stderr line. It never names artifacts,
even when an earlier result is still on disk. A publication reports
`"status":"lifted"`, `"scope":"emitted_paths"`,
`"semantic_validation":"not_run"`, the entry, the effective `options` and
`limits`, `mapped_instructions`, `optimized_instructions`,
`reported_exit_codes`, `lift_us`, and the absolute paths of the four
`artifacts` (`raw_ir`, `optimized_ir`, `diagnostics`, `recovery`). These fields
have deliberate limits:

- `lifted` restates the completeness claim above and nothing more. No
  generated code was executed or compared with native behavior.
- `limits` are decimal strings so a JSON number reader cannot round a 64-bit
  count.
- `mapped_instructions` counts guest instructions in the recovery report, not
  instruction visits.
- `optimized_instructions` is LLVM's own instruction count of `optimized_ir`.
  Compare sizes with it rather than by counting lines of the text.
- `reported_exit_codes` is the sorted set of `LiftExitCode` values that
  recovery events record: 1 for an ordinary pending `RET`, 10 or 11 for a
  handoff. A handoff is a successful lift, not an error, and the set does not
  predict every runtime exit, such as a memory fault.
- `lift_us` is the engine time of the lift in microseconds, optimization
  included and file I/O excluded. It appears only in this response, so the
  published files stay byte-deterministic.

`--output-dir` publishes the four artifacts into a leaf directory that the
request creates. Missing parents are created and a relative path resolves
against the caller's working directory. An existing leaf, whether a directory
(even an empty one) or a file, fails with `io.output_exists` and is left
untouched; other creation failures are `io.create_output_dir_failed`, and an
empty path is `cli.invalid_output_dir`. The leaf is claimed only after a
successful lift, so a failed request leaves the path free for a retry. Without
the option, artifacts atomically replace those in the working directory as
before.

Explicit observed-control-flow profiles (ADR 0011) replace exhaustive unknown
branch exploration with guarded coverage and truthful handoffs. Unlisted
conditional successors and indirect destinations execute to code 11; unlisted
RET destinations execute to code 10. No instruction is silently skipped.
Profile-guided success does not establish original-function completion or
coverage of unobserved paths; a native-equivalent caller-return check is
required for that claim.

## Deferred scope

Automatic lifting resolves bounded integer target expressions for register-indirect dispatch and, per ADR 0009, guarded image and stack values. Targets it cannot bound are handed to the host at run time (ADR 0011) rather than lifted. Automatic generic VMProtect devirtualization remains unsupported; explicit observed profiles can recover sample control flow without specializing architectural inputs.
