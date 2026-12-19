"""Entry point for the single-file builds made with PyInstaller."""

import sys

from iot_guardian.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
