#!/usr/bin/env python3
"""
SSL Certificate Generator for Blueprint Pro
Generates self-signed certificates for development and testing
"""

import os
import subprocess
import sys
from pathlib import Path

def generate_ssl_certificate():
    """Generate self-signed SSL certificate for development"""
    
    # Create certs directory
    certs_dir = Path("certs")
    certs_dir.mkdir(exist_ok=True)
    
    # Certificate paths
    key_file = certs_dir / "server.key"
    cert_file = certs_dir / "server.crt"
    
    # Check if certificates already exist
    if key_file.exists() and cert_file.exists():
        print("✅ SSL certificates already exist")
        return str(key_file), str(cert_file)
    
    print("🔐 Generating SSL certificates...")
    
    # Generate private key
    try:
        subprocess.run([
            "openssl", "genrsa", 
            "-out", str(key_file), 
            "2048"
        ], check=True, capture_output=True)
        print("✅ Private key generated")
    except subprocess.CalledProcessError as e:
        print(f"❌ Error generating private key: {e}")
        return None, None
    except FileNotFoundError:
        print("❌ OpenSSL not found. Installing fallback method...")
        return generate_ssl_fallback()
    
    # Generate certificate
    try:
        subprocess.run([
            "openssl", "req", "-new", "-x509",
            "-key", str(key_file),
            "-out", str(cert_file),
            "-days", "365",
            "-subj", "/C=US/ST=State/L=City/O=BlueprintPro/CN=localhost"
        ], check=True, capture_output=True)
        print("✅ SSL certificate generated")
    except subprocess.CalledProcessError as e:
        print(f"❌ Error generating certificate: {e}")
        return None, None
    
    print(f"🔐 SSL Certificate: {cert_file}")
    print(f"🔑 Private Key: {key_file}")
    
    return str(key_file), str(cert_file)

def generate_ssl_fallback():
    """Fallback SSL generation using Python cryptography library"""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        import datetime
        import ipaddress
        
        print("🔐 Using Python cryptography library...")
        
        # Create certs directory
        certs_dir = Path("certs")
        certs_dir.mkdir(exist_ok=True)
        
        # Generate private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        
        # Create certificate
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "State"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "City"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BlueprintPro"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.utcnow()
        ).not_valid_after(
            datetime.datetime.utcnow() + datetime.timedelta(days=365)
        ).add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        ).sign(private_key, hashes.SHA256())
        
        # Write private key
        key_file = certs_dir / "server.key"
        with open(key_file, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        # Write certificate
        cert_file = certs_dir / "server.crt"
        with open(cert_file, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        
        print("✅ SSL certificates generated using Python cryptography")
        return str(key_file), str(cert_file)
        
    except ImportError:
        print("❌ Cryptography library not available")
        print("💡 Install with: pip install cryptography")
        return None, None

if __name__ == "__main__":
    key_file, cert_file = generate_ssl_certificate()
    if key_file and cert_file:
        print("\n🚀 SSL certificates ready for HTTPS!")
        print("🔐 Your Blueprint Pro app will now use secure HTTPS connections")
    else:
        print("\n❌ Failed to generate SSL certificates")
        print("💡 You can still run the app with HTTP (less secure)")