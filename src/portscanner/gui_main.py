"""GUI entry point for Port Scanner."""
import sys


def main() -> int:
    """Main GUI entry point."""
    # Check for customtkinter
    try:
        import customtkinter as ctk
    except ImportError:
        print("Error: customtkinter not installed.")
        print("Install with: pip install 'portscanner[gui]'")
        return 1

    # Set appearance mode
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")

    # Create and run app
    from .gui.app import PortScannerApp
    app = PortScannerApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
