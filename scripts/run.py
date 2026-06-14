#!/usr/bin/env python3

import subprocess
import time
import signal
import os
import sys
import select
from itertools import combinations

PARSERS = ["go", "rust", "node", "python"]
THREADS = 14
TIMEOUT_HOURS = 3
TIMEOUT_SECONDS = TIMEOUT_HOURS * 3600


def build_rust():
    print("Building Rust project in release mode...")
    subprocess.run(["cargo", "build", "--release"], check=True)
    print("Build complete.")


def start_servers(parsers):
    processes = []
    for parser in parsers:
        if parser == "go":
            p = subprocess.Popen(
                ["./subApps/bin/go", "localhost:8080"],
            )
            processes.append(p)
            print("Started Go server on localhost:8080")
        elif parser == "python":
            p = subprocess.Popen(
                ["./subApps/python/.venv/bin/python", "./subApps/python/main.py", "localhost:8081"],
            )
            processes.append(p)
            print("Started Python server on localhost:8081")
        elif parser == "node":
            p = subprocess.Popen(
                ["npm", "--prefix", "subApps/node", "start", "--", "127.0.0.1:8082"],
            )
            processes.append(p)
            print("Started Node server on 127.0.0.1:8082")
    return processes


def stop_servers(processes):
    for p in processes:
        try:
            p.terminate()
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
    print("Servers stopped.")


def run_fuzzer(left, right):
    cmd = [
        "./target/release/furl",
        "--threads", str(THREADS),
        "--output", "fuzzing",
        "-r", left,
        "-l", right,
    ]
    print(f"Running: {' '.join(cmd)}")
    return subprocess.Popen(cmd)


def sleep_with_eof_check(seconds):
    end = time.time() + seconds
    while time.time() < end:
        remaining = end - time.time()
        if remaining <= 0:
            break
        # Use select with a short timeout to check for stdin activity
        rlist, _, _ = select.select([sys.stdin], [], [], min(remaining, 1.0))
        if rlist:
            # Try to read; if EOF (Ctrl+D), this will raise EOFError
            data = sys.stdin.read(1)
            if not data:  # EOF
                raise EOFError("Ctrl+D pressed")


def main():
    build_rust()

    combos = list(combinations(PARSERS, 2))
    print(f"Will run {len(combos)} parser combinations")

    try:
        for left, right in combos:
            print(f"\n=== Combination: {left} (right) vs {right} (left) ===")

            servers = start_servers([left, right])
            fuzzer = run_fuzzer(left, right)

            try:
                print(f"Waiting {TIMEOUT_HOURS} hours (Ctrl+D to skip, Ctrl+C to quit)...")
                sleep_with_eof_check(TIMEOUT_SECONDS)
            except EOFError:
                print("\nSkipping current run...")
            finally:
                try:
                    fuzzer.send_signal(signal.SIGINT)
                    fuzzer.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    fuzzer.kill()
                stop_servers(servers)

        print("\nAll combinations complete.")
    except KeyboardInterrupt:
        print("\nStopping program...")
        sys.exit(0)


if __name__ == "__main__":
    main()
