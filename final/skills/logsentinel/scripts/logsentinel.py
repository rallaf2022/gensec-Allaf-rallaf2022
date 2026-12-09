"""Skill entry point for LogSentinel.

This thin wrapper exists so an agent using the logsentinel skill can
run the full application with one command. It simply forwards its
arguments to final/app.py and prints the report summary.
"""

import subprocess
import sys
from pathlib import Path

FINAL_DIR = Path(__file__).resolve().parents[3]


def main():
    """Run app.py with the same arguments this script received."""
    command = [sys.executable, str(FINAL_DIR / "app.py")] + sys.argv[1:]
    result = subprocess.run(command, cwd=FINAL_DIR)
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
