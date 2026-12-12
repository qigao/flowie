"""Check the selected TurboRaft Slate SDK before compiling the cluster extension."""
import json
from pathlib import Path
import sys


record, required, header = sys.argv[1:]
package = json.loads(Path(record).read_bytes())
if package["name"] != "turboraft_headers":
    sys.exit(f"{record}: expected turboraft_headers, found {package['name']}")
if package["version"] != required:
    sys.exit(f"TurboRaft {required} required, found {package['version']} in {record}")
Path(header).write_text("/* The selected TurboRaft SDK matches TURBORAFT_VERSION. */\n",
                        encoding="utf-8")
