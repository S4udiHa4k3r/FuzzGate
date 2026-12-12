#!/usr/bin/env python3
# language: Python, file: run.py
"""
FuzzGate runner.

Engines:
  libfuzzer  - clang++ -fsanitize=fuzzer,address (needs full LLVM with libFuzzer)
  mutation   - built-in Python mutator driving an ASan harness (works everywhere clang does)
  auto       - try libFuzzer, fall back to mutation

usage:
  python run.py --seconds 60 --engine auto
  python run.py --seconds 30 --engine mutation
"""
import argparse
import glob
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CRASH_DIR = os.path.join(HERE, "crashes")
CORPUS_DIR = os.path.join(HERE, "corpus")
REPORT_JSON = os.path.join(HERE, "report.json")
REPORT_MD = os.path.join(HERE, "report.md")
NOISE = ("__asan", "__interceptor", "LLVMFuzzer", "fuzzer", "libFuzzer")


def find_tool(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def ensure_seed():
    os.makedirs(CORPUS_DIR, exist_ok=True)
    if not os.listdir(CORPUS_DIR):
        with open(os.path.join(CORPUS_DIR, "seed"), "wb") as fh:
            fh.write(b"FGF1\x04\x00ABCD")


def build_libfuzzer(cxx, out):
    cmd = [cxx, "-g", "-O1", "-fsanitize=fuzzer,address",
           "fuzz_parser.cpp", "parser.cpp", "-o", out]
    print("[*] build (libFuzzer): " + " ".join(cmd))
    try:
        return subprocess.run(cmd, cwd=HERE).returncode == 0
    except OSError:
        return False


def build_harness(cxx, out):
    cmd = [cxx, "-g", "-O1", "-fsanitize=address",
           "afl_harness.cpp", "parser.cpp", "-o", out]
    print("[*] build (ASan harness): " + " ".join(cmd))
    try:
        return subprocess.run(cmd, cwd=HERE).returncode == 0
    except OSError:
        return False


def classify_asan(text):
    crash = "unknown"
    m = re.search(r"ERROR: AddressSanitizer: (\S+)", text)
    if m:
        crash = m.group(1)
    if "runtime error:" in text:
        m2 = re.search(r"runtime error: ([^\n]+)", text)
        if m2:
            crash = m2.group(1).strip()
    frames = re.findall(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(\S+)", text)
    key = [f for f in frames if not f.startswith(NOISE)]
    return crash, (" > ".join(key[:3]) if key else "unknown")


def replay(out, artifact):
    try:
        p = subprocess.run([out, "-runs=1", artifact], cwd=HERE,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, errors="replace", timeout=120)
        return p.stdout
    except subprocess.TimeoutExpired:
        return "timeout"


def minimize(out, artifact, dst):
    cmd = [out, "-minimize_crash=1", "-runs=100000",
           "-exact_artifact_path=" + dst, artifact]
    try:
        subprocess.run(cmd, cwd=HERE, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=120)
    except subprocess.TimeoutExpired:
        pass


# ---------------------------------------------------------------- mutation

def mutate(data, rng):
    b = bytearray(data)
    choice = rng.randrange(7)
    if choice == 0 and b:
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    elif choice == 1 and b:
        i = rng.randrange(len(b))
        b[i] = rng.randrange(256)
    elif choice == 2:
        i = rng.randrange(len(b) + 1)
        b[i:i] = bytes([rng.randrange(256)])
    elif choice == 3 and len(b) > 1:
        del b[rng.randrange(len(b))]
    elif choice == 4:
        # structured: valid magic, oversized length, exact payload
        length = rng.randrange(65, 400)
        b = bytearray(b"FGF1" + length.to_bytes(2, "little"))
        b += bytes(rng.randrange(256) for _ in range(length))
    elif choice == 5:
        # structured: valid magic, length close to buffer edge
        length = rng.randrange(60, 130)
        b = bytearray(b"FGF1" + length.to_bytes(2, "little"))
        b += bytes(rng.randrange(256) for _ in range(length))
    else:
        b += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 48)))
    return bytes(b[:4096])


def mutation_fuzz(cxx, seconds):
    harness = os.path.join(HERE, "parser_harness" + (".exe" if os.name == "nt" else ""))
    if not build_harness(cxx, harness):
        print("[!] ASan harness build failed")
        return 1

    ensure_seed()
    seeds = []
    for p in glob.glob(os.path.join(CORPUS_DIR, "*")):
        if os.path.isfile(p):
            seeds.append(open(p, "rb").read())
    if not seeds:
        seeds = [b"FGF1\x04\x00ABCD"]

    rng = random.Random(0xC0FFEE)
    os.makedirs(CRASH_DIR, exist_ok=True)
    tmp = os.path.join(HERE, "crash_input.tmp")

    results, seen = [], {}
    iters = 0
    t0 = time.time()
    while time.time() - t0 < seconds and len(results) < 32:
        base = rng.choice(seeds)
        data = mutate(base, rng)
        iters += 1
        with open(tmp, "wb") as fh:
            fh.write(data)
        try:
            p = subprocess.run([harness, tmp], cwd=HERE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True,
                               errors="replace", timeout=30)
            out, rc = p.stdout, p.returncode
        except subprocess.TimeoutExpired:
            continue

        crashed = (rc != 0) or ("AddressSanitizer" in out) or ("runtime error:" in out)
        if not crashed:
            continue

        crash, sig = classify_asan(out)
        if crash == "unknown":
            crash = "exit_0x%08X" % (rc & 0xFFFFFFFF)
        key = (crash, sig)
        if key in seen:
            seen[key]["duplicates"] += 1
            continue

        dst = os.path.join(CRASH_DIR, "crash_%03d_%08x" % (len(results), rng.getrandbits(32)))
        shutil.copyfile(tmp, dst)
        rec = {"artifact": os.path.basename(dst), "crash": crash,
               "signature": sig, "duplicates": 0, "minimized": None}
        seen[key] = rec
        results.append(rec)
        print("[+] crash: %-30s %s" % (crash, sig))

    if os.path.exists(tmp):
        os.remove(tmp)

    print("[*] iterations: %d | unique crashes: %d" % (iters, len(results)))
    write_report(harness, results)
    return 0


# ---------------------------------------------------------------- report

def write_report(target, results):
    results.sort(key=lambda r: r["crash"])
    with open(REPORT_JSON, "w", encoding="utf-8") as fh:
        json.dump({"target": os.path.basename(target), "crashes": results}, fh, indent=2)

    lines = ["# FuzzGate report", "",
             "target: `%s`" % os.path.basename(target),
             "unique crashes: **%d**" % len(results), "",
             "| crash | signature | artifact | dupes | minimized |",
             "|-------|-----------|----------|-------|-----------|"]
    for r in results:
        lines.append("| %s | `%s` | `%s` | %d | `%s` |" % (
            r["crash"], r["signature"], r["artifact"], r["duplicates"],
            r["minimized"] or "-"))
    with open(REPORT_MD, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print()
    for r in results:
        print("    %-34s %s  (%s)" % (r["crash"], r["signature"], r["artifact"]))
    print("[*] report -> report.json / report.md")


# ---------------------------------------------------------------- libFuzzer

def libfuzzer_path(cxx, seconds, jobs, do_minimize):
    out = os.path.join(HERE, "fuzz_parser" + (".exe" if os.name == "nt" else ""))
    if not build_libfuzzer(cxx, out):
        return False
    if not os.path.exists(out):
        return False

    ensure_seed()
    os.makedirs(CRASH_DIR, exist_ok=True)
    cmd = [out, "-max_total_time=%d" % seconds,
           "-artifact_prefix=" + CRASH_DIR + os.sep,
           "-rss_limit_mb=2048", "-print_final_stats=1"]
    if jobs > 1:
        cmd += ["-jobs=%d" % jobs, "-workers=%d" % jobs]
    cmd.append(CORPUS_DIR)
    print("[*] fuzz: " + " ".join(cmd))
    subprocess.run(cmd, cwd=HERE)

    results, seen = [], {}
    for art in sorted(glob.glob(os.path.join(CRASH_DIR, "*"))):
        if os.path.isdir(art):
            continue
        crash, sig = classify_asan(replay(out, art))
        key = (crash, sig)
        if key in seen:
            seen[key]["duplicates"] += 1
            continue
        rec = {"artifact": os.path.basename(art), "crash": crash,
               "signature": sig, "duplicates": 0, "minimized": None}
        if do_minimize:
            dst = os.path.join(CRASH_DIR, "min_" + os.path.basename(art))
            minimize(out, art, dst)
            if os.path.exists(dst):
                rec["minimized"] = os.path.basename(dst)
        seen[key] = rec
        results.append(rec)

    print("[*] unique crashes: %d" % len(results))
    write_report(out, results)
    return True


def main():
    ap = argparse.ArgumentParser(prog="fuzzgate")
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--cc", default=None, help="clang++ path")
    ap.add_argument("--engine", choices=["auto", "libfuzzer", "mutation"], default="auto")
    ap.add_argument("--no-minimize", action="store_true")
    args = ap.parse_args()

    cxx = args.cc or find_tool(["clang++", "clang", "clang-cl"])
    if not cxx:
        print("[!] clang not found. install LLVM or pass --cc")
        return 1

    if args.engine == "libfuzzer":
        ok = libfuzzer_path(cxx, args.seconds, args.jobs, not args.no_minimize)
        if not ok:
            print("[!] libFuzzer build failed (this clang has no -fsanitize=fuzzer)")
            return 1
        return 0

    if args.engine == "mutation":
        return mutation_fuzz(cxx, args.seconds)

    # auto: try libFuzzer, fall back to mutation
    if libfuzzer_path(cxx, args.seconds, args.jobs, not args.no_minimize):
        return 0
    print("[*] libFuzzer unavailable, falling back to the mutation engine")
    return mutation_fuzz(cxx, args.seconds)


if __name__ == "__main__":
    sys.exit(main())
