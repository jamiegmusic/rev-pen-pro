#!/usr/bin/env python3
"""
CLI Launcher for AI Security Copilot
"""

import sys
import os

def main():
    """Launch CLI interface"""
    print("AI Security Copilot - CLI Interface")
    print("=" * 50)

    try:
        # Import and run CLI
        from ai_conversation_interface import cli_interface
        import asyncio

        print("Starting CLI interface...")
        asyncio.run(cli_interface())

    except ImportError as e:
        print(f"ERROR: Failed to import CLI interface: {e}")
        print("Make sure ai_conversation_interface.py exists")
    except Exception as e:
        print(f"ERROR: CLI failed: {e}")

if __name__ == "__main__":
    main()
