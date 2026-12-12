"""Run the server check and assert the configured log record is emitted."""
import re
import subprocess
import sys

program, level, expected, *max_inflight = sys.argv[1:]
args = [program, "--check", "--protocol-store-driver", "sqlite",
        "--protocol-store-options", '{"filename":":memory:"}', "--log-level", level]
if max_inflight:
    args.extend(["--max-inflight", *max_inflight])
process = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
print(process.stdout, end="")
process.check_returncode()
if not re.search(expected, process.stdout):
    sys.exit("Missing expected server log: " + expected)
