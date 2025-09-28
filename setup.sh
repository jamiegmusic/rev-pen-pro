#!/bin/bash

echo "🔥 Setting up Professional Penetration Testing Agent"

# Update system
sudo apt update && sudo apt upgrade -y

# Install system dependencies
sudo apt install -y \
    python3.11 \
    python3-pip \
    python3-venv \
    nmap \
    masscan \
    sqlmap \
    nikto \
    dirb \
    gobuster \
    hydra \
    john \
    hashcat \
    metasploit-framework \
    docker.io \
    postgresql \
    redis-server \
    tor \
    proxychains4

# Create virtual environment
python3 -m venv pentest_env
source pentest_env/bin/activate

# Install Python packages
pip install --upgrade pip
pip install -r requirements.txt

# Additional security tools
pip install droopescan wpscan

# Setup Metasploit RPC
sudo systemctl start postgresql
sudo msfdb init
sudo systemctl enable metasploit

# Create directories
mkdir -p {logs,config,templates,reports,exploits,payloads,wordlists}

# Download wordlists
wget -O wordlists/common.txt https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt
wget -O wordlists/subdomains.txt https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt

# Setup permissions
chmod +x pentest_agent.py
chmod 600 config/agent_config.yaml

# Compile Python bytecode for speed
python -m py_compile pentest_agent.py

echo "✅ Professional Penetration Testing Agent Setup Complete!"
echo "🚀 Run with: python pentest_agent.py interactive"
