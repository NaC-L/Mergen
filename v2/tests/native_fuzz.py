"""Compare lifted code with the host CPU on many random programs.

    cmake --build build --target mergen_v2_native_fuzz
    python tests/native_fuzz.py build/mergen_v2_native_fuzz.exe 1 300 guarded,static-flat

Splits the seeds over parallel processes and continues after a seed that crashes
or times out. Prints every program that is not "ok", then a tally per mode. Exits
with 1 if a program gave a wrong result, crashed or timed out. NativeFuzz.cpp
lists the modes and explains how to replay one program.
"""

import argparse
import collections
import concurrent.futures
import re
import subprocess
import sys

SEEDS_PER_PROCESS = 10
ADDRESSES_TAKEN = 2  # Something else was loaded at a fixed guest address.
START_ATTEMPTS = 20


def run_seeds(arguments, start, end):
    output, seed, attempts = [], start, 0
    while seed < end:
        command = [arguments.program, "fuzz", str(seed), str(end - seed), arguments.modes]
        command += ["--stats"] * arguments.stats
        command += ["--shrink-handoffs"] * arguments.shrink_handoffs
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode == ADDRESSES_TAKEN and attempts < START_ATTEMPTS:
            attempts += 1
            continue
        if result.returncode in (1, ADDRESSES_TAKEN):
            sys.exit(result.stdout.strip() or result.stderr.strip())
        output += result.stdout.splitlines()
        if result.returncode == 0:
            break
        seen = re.findall(r"^seed (\d+)", result.stdout, re.M)
        seed = int(seen[-1]) if seen else seed
        output.append(f"  STOPPED with exit code {result.returncode} in seed {seed}")
        seed += 1
    return output


def main():
    parser = argparse.ArgumentParser(description="Fuzz the lifter against the host CPU.")
    parser.add_argument("program", help="path of mergen_v2_native_fuzz")
    parser.add_argument("first", type=int, help="first seed")
    parser.add_argument("count", type=int, help="number of seeds")
    parser.add_argument("modes", help='comma-separated modes, or "all"')
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--stats", action="store_true", help="print lift time and IR size")
    parser.add_argument("--shrink-handoffs", action="store_true", help="also reduce handoffs")
    arguments = parser.parse_args()

    end = arguments.first + arguments.count
    starts = range(arguments.first, end, SEEDS_PER_PROCESS)
    tally, failed, heading, printed = collections.Counter(), False, None, None
    with concurrent.futures.ThreadPoolExecutor(arguments.jobs) as pool:
        chunks = pool.map(
            lambda start: run_seeds(arguments, start, min(start + SEEDS_PER_PROCESS, end)), starts)
        for line in (line for chunk in chunks for line in chunk):
            if line.startswith("TALLY"):
                _, name, number = line.split()
                tally[name] += int(number)
            elif line.startswith("seed"):
                heading = line
            else:
                if heading != printed:
                    print(heading)
                    printed = heading
                print(line, flush=True)
                failed |= line.startswith(("  mismatch", "  STOPPED"))
    for name, number in sorted(tally.items()):
        print(f"{name} {number}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
