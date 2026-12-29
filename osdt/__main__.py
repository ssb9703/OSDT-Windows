"""Allow running OSDT via `python -m osdt`."""

from osdt.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
