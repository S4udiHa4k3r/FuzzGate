# FuzzGate

A complete fuzzing harness: a deliberately buggy parser, a libFuzzer target, an AFL++ target, and a runner with two engines (libFuzzer and a built-in mutation engine) that finds, classifies, dedups and reports crashes.

## Layout

| file | role |
|------|------|
| `parser.h` / `parser.cpp` | demo target — `FGF1` container parser with a stack overflow |
| `fuzz_parser.cpp` | libFuzzer entry (`LLVMFuzzerTestOneInput`) |
| `afl_harness.cpp` | file-per-run harness (used by the mutation engine and AFL++) |
| `run.py` | orchestration, crash triage, report |
| `corpus/` | seed corpus (auto-created) |
| `crashes/` | artifacts (auto-created) |

## Engines

`run.py --engine auto` (default) tries libFuzzer first; if the compiler has no `-fsanitize=fuzzer`, it falls back to the built-in mutation engine.

| engine | needs | notes |
|--------|-------|-------|
| `libfuzzer` | clang with libFuzzer (full LLVM, Linux/WSL) | coverage-guided, `-jobs/-workers` |
| `mutation` | clang with ASan (works with llvm-mingw on Windows) | structured + generic mutation, ASan crash signatures |
| `auto` | clang | libFuzzer if possible, else mutation |

Note: the llvm-mingw clang installed on this machine reports `unsupported option '-fsanitize=fuzzer'`, so `auto` lands on the mutation engine here. That is expected.

## Run

```bash
python run.py --seconds 60 --engine auto
python run.py --seconds 30 --engine mutation
python run.py --engine libfuzzer --seconds 120 --jobs 2
```

The runner:

1. builds the target (`-fsanitize=fuzzer,address` or `-fsanitize=address`)
2. fuzzes for `--seconds`
3. replays every artifact, extracts `AddressSanitizer: <type>` + first real stack frames
4. dedups by `(type, frames)`
5. minimizes with `-minimize_crash=1` when on libFuzzer
6. writes `report.json` and `report.md`

## Verified run (this machine)

```
[*] libFuzzer unavailable, falling back to the mutation engine
[*] build (ASan harness): clang++ ... -fsanitize=address afl_harness.cpp parser.cpp
[+] crash: stack-buffer-overflow   fg_parse(unsigned > main > __tmainCRTStartup
[*] iterations: 110 | unique crashes: 1
```

Sample output kept in `crashes/`, `report.json`, `report.md`.

## AFL++

```bash
afl-clang-fast++ -g -O1 -fsanitize=address afl_harness.cpp parser.cpp -o afl_parser
afl-fuzz -i corpus -o afl_out -- ./afl_parser @@
```

## The demo bug

`fg_parse` reads a `u16 length` from the `FGF1` header and copies that many bytes into `char buf[64]`. Lengths above 64 overflow the stack; ASan reports `stack-buffer-overflow in fg_parse`. The point is the pipeline: find -> classify -> dedup -> report.

## Next steps

- Add structure-aware mutation for the `FGF1` header (already partially done in `mutate`).
- Add a libFuzzer dictionary (`-dict=fgf.dict`) with `FGF1` tokens.
- Wire corpus minimization (`-merge=1`) into the runner.
- Add a stack-hash based dedup that survives PIE/ASLR (use symbol+offset already emitted by ASan).
