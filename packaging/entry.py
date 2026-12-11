"""Top-level PyInstaller entrypoint (avoids relative-import issues in __main__)."""

from retype.app import main

if __name__ == "__main__":
    raise SystemExit(main())
