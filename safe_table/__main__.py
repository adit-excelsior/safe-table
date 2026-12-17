"""Allow running via `python -m safe_table`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
