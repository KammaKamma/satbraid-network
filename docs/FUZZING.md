# Fuzzing

`CLAUDE.md` § Development gate names three fuzz targets as required, beyond the property tests
already in each crate: the canonical encoder (round-trip, canonicity), the risk engine (exposure
arithmetic, concurrency), and wallet policy (single-use authorization). All three exist:

| Crate | Target | What it checks |
| --- | --- | --- |
| `crates/protocol/fuzz` | `decode_cbor` | `decode` never panics on adversarial bytes; if it succeeds, `encode(decode(bytes)) == bytes` (canonicity) |
| `crates/risk/fuzz` | `exposure_ops` | admitted exposure across arbitrary reserve/release sequences never exceeds `h_global` |
| `crates/wallet-policy/fuzz` | `single-use-auth` | an issued authorization executes at most once, never above its amount, never to another recipient |

Each `fuzz/` directory is a separate Cargo package with its own `[workspace]` table, deliberately
detached from the root workspace — `cargo build --workspace` / `clippy --workspace` /
`test --workspace` never touch it, and it is not a required part of the standard gate.

## Running on Windows (MSVC)

`cargo-fuzz` requires a **nightly** Rust toolchain (`rustup toolchain install nightly`, then
`cargo install cargo-fuzz`). On Windows-MSVC specifically, libFuzzer's SanitizerCoverage
instrumentation and AddressSanitizer runtime need Clang/LLVM's runtime libraries, which the MSVC
toolchain does not ship. Install LLVM for Windows (e.g. `winget install --id LLVM.LLVM`), then set,
in the same shell you run `cargo +nightly fuzz` from:

```bash
export LIB="C:\\Program Files\\LLVM\\lib\\clang\\22\\lib\\windows;$LIB"
export PATH="/c/Program Files/LLVM/lib/clang/22/lib/windows:$PATH"
```

(adjust the `22` to whatever LLVM version `winget` installed). `LIB` is needed at link time
(`clang_rt.asan_dynamic_runtime_thunk-*.lib`); `PATH` is needed at run time so the fuzz binary can
find `clang_rt.asan_dynamic-*.dll`. Without both, linking fails with `LNK1104` (or `LNK2001`/
`LNK1120` for unresolved `__sancov_*` symbols if the sanitizer is disabled with `-s none` instead)
and, if only `LIB` is set, the built binary fails at runtime with `STATUS_DLL_NOT_FOUND`
(exit code `0xc0000135`).

```bash
cd crates/protocol && cargo +nightly fuzz run decode_cbor -- -max_total_time=60
cd crates/risk && cargo +nightly fuzz run exposure_ops -- -max_total_time=60
cd crates/wallet-policy && cargo +nightly fuzz run single-use-auth -- -max_total_time=60
```

Each has run clean (no crash artifacts) for at least a million executions as of this writing;
`fuzz/corpus/` accumulates interesting inputs across runs and is gitignored, same as
`fuzz/artifacts/` and `fuzz/target/`.
