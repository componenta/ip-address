"""Verify the classification tests kill every removal of a constant range.

Pest marks class-constant declarations as uncovered because they are not
executable lines. This complements rather than adjusts Pest's raw score.
All edits are confined to the CI checkout and restored in finally.
"""
from pathlib import Path
import re
import subprocess

source = Path("src/IpAddress.php")
original = source.read_text()
pattern = re.compile(r"private const array (PRIVATE_RANGES|LOOPBACK_RANGES|LINK_LOCAL_RANGES|MULTICAST_RANGES) = \[(.*?)\];", re.S)
mutants = []
for block in pattern.finditer(original):
    for entry in re.finditer(r"(?m)^[ \t]*'([^']+)',\n", block.group(2)):
        start = block.start(2) + entry.start()
        end = block.start(2) + entry.end()
        mutants.append((block.group(1), entry.group(1), start, end))
if not mutants:
    raise SystemExit("No classification mutations found")

command = ["php", "vendor/bin/pest", "--configuration", "phpunit.xml.dist", "--colors=never", "--filter", "classifies address categories at their boundaries"]
baseline = subprocess.run(command, capture_output=True, text=True, timeout=30)
if baseline.returncode or not re.search(r"Tests:\s+\d+ passed", baseline.stdout):
    raise SystemExit("Baseline classification tests must pass:\n" + baseline.stdout + baseline.stderr)

killed = 0
try:
    for name, entry, start, end in mutants:
        source.write_text(original[:start] + original[end:])
        subprocess.run(["php", "-l", str(source)], check=True, capture_output=True)
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        if result.returncode == 1 and re.search(r"Tests:\s+\d+ failed", result.stdout):
            killed += 1
            print(f"KILLED {name}: {entry}", flush=True)
        else:
            print(f"NOT KILLED {name}: {entry}\n{result.stdout}\n{result.stderr}", flush=True)
finally:
    source.write_text(original)
print(f"Classification constant mutations killed: {killed}/{len(mutants)}")
if killed != len(mutants):
    raise SystemExit(1)
