"""Embed the exact asset bytes and return their length without the trailing NUL."""
from pathlib import Path
import sys

source, output, symbol, header, function = sys.argv[1:]
data = Path(source).read_bytes()
rows = [", ".join(f"0x{byte:02x}" for byte in data[i:i + 16]) + ","
        for i in range(0, len(data), 16)]
rows.append("0x00")
content = "\n  ".join(rows)
Path(output).write_text(
    f'#include "{header}"\n\nstatic const unsigned char {symbol}[] = {{\n  {content}\n}};\n\n'
    f'const char *{function}(size_t *size_out) {{\n'
    f'  if (size_out) *size_out = sizeof({symbol}) - 1u;\n'
    f'  return (const char *){symbol};\n}}\n', encoding="utf-8")
