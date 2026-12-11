"""Top-level PyInstaller entrypoint (avoids relative-import issues in __main__)."""

import sys
import traceback

from retype.app import main


def _ensure_utf8_stdio() -> None:
    """Reconfigure stdout/stderr to UTF-8 (PyInstaller ignores PYTHONUTF8 on Windows)."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _run() -> int:
    _ensure_utf8_stdio()
    try:
        return main()
    except SystemExit:
        raise
    except Exception:
        tb = traceback.format_exc()
        if sys.stderr is not None:
            try:
                sys.stderr.write(tb)
                sys.stderr.flush()
            except Exception:
                pass
        try:
            from retype.config import config_dir

            log_path = config_dir() / "retype.log"
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(tb + "\n")
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(_run())
