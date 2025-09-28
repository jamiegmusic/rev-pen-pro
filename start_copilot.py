#!/usr/bin/env python3
"""
Start AI Security Copilot
Simple launcher without Unicode issues
"""

import subprocess
import sys
import time
import logging

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger("StartCopilot")

def main():
    """Main function"""
    print("AI Security Copilot - Starting Services")
    print("=" * 50)

    try:
        # Start AI Backend Lite
        print("Starting AI Backend...")
        ai_process = subprocess.Popen([sys.executable, "ai_backend_lite.py"])
        print(f"AI Backend started (PID: {ai_process.pid})")
        time.sleep(3)

        # Check if AI backend is running
        if ai_process.poll() is None:
            print("SUCCESS: AI Backend is running!")
            print()
            print("Access URLs:")
            print("  AI Backend API: http://localhost:8180/docs")
            print("  Health Check:   http://localhost:8180/health")
            print()
            print("Try the API:")
            print("  curl http://localhost:8180/health")
            print()
            print("Or test with a chat request:")
            print('  curl -X POST http://localhost:8180/chat/completions \\')
            print('    -H "Content-Type: application/json" \\')
            print('    -d \'{"messages":[{"role":"user","content":"Hello"}]}\'')
            print()
            print("Press Ctrl+C to stop the service")

            # Keep running
            try:
                ai_process.wait()
            except KeyboardInterrupt:
                print("\\nStopping AI Backend...")
                ai_process.terminate()
                ai_process.wait()
                print("AI Backend stopped.")

        else:
            print("ERROR: AI Backend failed to start")
            stdout, stderr = ai_process.communicate()
            if stdout:
                print("STDOUT:", stdout.decode())
            if stderr:
                print("STDERR:", stderr.decode())

    except KeyboardInterrupt:
        print("\\nShutdown requested...")
    except Exception as e:
        logger.error(f"Failed to start: {e}")
    finally:
        print("Goodbye!")

if __name__ == "__main__":
    main()