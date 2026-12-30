"""Main entry point for portscanner."""
from .cli import run_cli


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    import sys
    sys.exit(main())
