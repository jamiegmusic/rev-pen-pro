#!/usr/bin/env python3
"""
JAMIE'S ULTIMATE SECURITY STUDIO - QUICK START LAUNCHER
One-click startup for complete security analysis platform
"""

import os
import sys
import subprocess
import time
import webbrowser
from pathlib import Path

# Banner
BANNER = """
🔥╔══════════════════════════════════════════════════════════════════╗🔥
  ║                                                                    ║
  ║    ██╗ █████╗ ███╗   ███╗██╗███████╗██╗███████╗                   ║
  ║    ██║██╔══██╗████╗ ████║██║██╔════╝██║██╔════╝                   ║  
  ║    ██║███████║██╔████╔██║██║█████╗  ██║███████╗                   ║
  ║██   ██║██╔══██║██║╚██╔╝██║██║██╔══╝  ██║╚════██║                   ║
  ║╚█████╔╝██║  ██║██║ ╚═╝ ██║██║███████╗██║███████║                   ║
  ║ ╚════╝ ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝╚══════╝╚═╝╚══════╝                   ║
  ║                                                                    ║
  ║                🛡️ ULTIMATE SECURITY STUDIO 🛡️                     ║
  ║           Complete PenTest + AI + Blueprint Platform               ║
🔥╚══════════════════════════════════════════════════════════════════╝🔥

🚀 ONE-CLICK COMPLETE SECURITY ANALYSIS & BLUEPRINT GENERATION
"""

def check_python_version():
    """Check if Python version is compatible"""
    if sys.version_info < (3, 8):
        print("❌ Error: Python 3.8+ required")
        print(f"   Current version: {sys.version}")
        sys.exit(1)
    print(f"✅ Python {sys.version_info.major}.{sys.version_info.minor} - Compatible")

def install_dependencies():
    """Install required dependencies"""
    print("🔧 Checking dependencies...")
    
    requirements_file = Path("requirements_unified.txt")
    if requirements_file.exists():
        print("📦 Installing dependencies...")
        try:
            subprocess.run([
                sys.executable, "-m", "pip", "install", "-r", "requirements_unified.txt"
            ], check=True, capture_output=True)
            print("✅ Dependencies installed successfully")
        except subprocess.CalledProcessError as e:
            print(f"⚠️ Warning: Some dependencies may not have installed: {e}")
            print("💡 You may need to install them manually")
    else:
        print("⚠️ requirements_unified.txt not found - installing core packages...")
        core_packages = ["fastapi", "uvicorn", "httpx", "aiofiles"]
        for package in core_packages:
            try:
                subprocess.run([sys.executable, "-m", "pip", "install", package], 
                             check=True, capture_output=True)
                print(f"✅ {package}")
            except:
                print(f"❌ {package}")

def check_tools():
    """Check available security tools"""
    print("🛠️ Checking security tools...")
    
    tools_status = {}
    
    # Check Nuclei
    try:
        result = subprocess.run(['nuclei', '-version'], 
                              capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            tools_status['nuclei'] = 'available'
            print("✅ Nuclei - Available")
        else:
            tools_status['nuclei'] = 'not_found'
            print("❌ Nuclei - Not found")
    except:
        tools_status['nuclei'] = 'not_found'
        print("❌ Nuclei - Not found")
    
    # Check Nmap
    try:
        result = subprocess.run(['nmap', '--version'], 
                              capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            tools_status['nmap'] = 'available'
            print("✅ Nmap - Available")
        else:
            tools_status['nmap'] = 'not_found'
            print("❌ Nmap - Not found")
    except:
        tools_status['nmap'] = 'not_found'
        print("❌ Nmap - Not found")
    
    # PowerShell (Windows)
    if os.name == 'nt':
        tools_status['powershell'] = 'available'
        print("✅ PowerShell - Available (Windows)")
    
    available_count = len([t for t, s in tools_status.items() if s == 'available'])
    print(f"🎯 Security Tools Status: {available_count}/{len(tools_status)} available")
    
    if available_count == 0:
        print("\n⚠️  WARNING: No security tools found!")
        print("💡 Install tools for better scanning:")
        print("   • Nuclei: https://github.com/projectdiscovery/nuclei")
        print("   • Nmap: https://nmap.org/download.html")
        print("   • Or use the built-in PowerShell-based scanning")
    
    return tools_status

def start_studio():
    """Start the Ultimate Security Studio"""
    print("\n🚀 Starting Jamie's Ultimate Security Studio...")
    
    # Check if unified_backend.py exists
    backend_file = Path("unified_backend.py")
    if not backend_file.exists():
        print("❌ Error: unified_backend.py not found!")
        print("💡 Make sure you're running this from the correct directory")
        sys.exit(1)
    
    try:
        # Start the backend server
        print("🔥 Launching unified backend...")
        print("🌐 Studio will be available at: http://localhost:6000")
        print("⏳ Starting server (this may take a few seconds)...")
        
        # Launch server
        process = subprocess.Popen([
            sys.executable, "unified_backend.py"
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        
        # Wait a bit for server to start
        time.sleep(3)
        
        # Open browser
        try:
            webbrowser.open("http://localhost:6000")
            print("🌍 Browser opened automatically")
        except:
            print("💻 Please open http://localhost:6000 in your browser")
        
        print("\n" + "="*70)
        print("🎉 JAMIE'S ULTIMATE SECURITY STUDIO IS RUNNING! 🎉")
        print("="*70)
        print("🔗 Interface: http://localhost:6000")
        print("📊 Features: PenTest + AI Analysis + Blueprint Generation")
        print("⚡ Status: One-Click Complete Analysis Ready!")
        print("="*70)
        print("\n⌨️ Press Ctrl+C to stop the studio")
        
        # Keep process running
        try:
            process.wait()
        except KeyboardInterrupt:
            print("\n🛑 Shutting down studio...")
            process.terminate()
            print("✅ Studio stopped")
            
    except Exception as e:
        print(f"❌ Error starting studio: {e}")
        sys.exit(1)

def main():
    """Main launcher function"""
    print(BANNER)
    
    print("🔍 Pre-flight checks...")
    check_python_version()
    install_dependencies()
    tools_status = check_tools()
    
    print("\n" + "="*50)
    print("✅ SYSTEM READY")
    print("="*50)
    
    # Display capabilities
    available_tools = [tool for tool, status in tools_status.items() if status == 'available']
    print(f"🛠️ Available Tools: {', '.join(available_tools) if available_tools else 'Built-in scanning only'}")
    print("🎯 Capabilities: Web Security Scanning, AI Analysis, Blueprint Generation")
    print("📱 Blueprint Types: Web App, Desktop App, Mobile App")
    print("🚀 Ready for one-click complete security analysis!")
    
    # Start the studio
    input("\n👑 Press ENTER to launch Jamie's Ultimate Security Studio...")
    start_studio()

if __name__ == "__main__":
    main()