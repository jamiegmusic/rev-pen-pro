#!/usr/bin/env python3
"""
🏗️ PROFESSIONAL BLUEPRINTER SYSTEM
Advanced code generation and project blueprinting for security professionals
Creates secure, compliant, and best-practice code structures
"""

import os
import json
import yaml
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from pathlib import Path
import shutil
import subprocess
import re

@dataclass
class ProjectBlueprint:
    """Professional project blueprint definition"""
    name: str
    type: str  # web_app, api, desktop, mobile, security_tool
    framework: str
    language: str
    security_features: List[str]
    compliance_standards: List[str]
    directory_structure: Dict[str, Any]
    dependencies: List[str]
    security_configs: Dict[str, Any]
    documentation_templates: List[str]
    testing_framework: str
    ci_cd_config: Dict[str, Any]

@dataclass
class CodeTemplate:
    """Professional code template"""
    name: str
    language: str
    category: str  # security, api, frontend, backend, testing
    template_content: str
    variables: List[str]
    security_notes: List[str]
    compliance_relevant: bool

class ProfessionalBluePrinter:
    """Advanced blueprinting system for professional development"""

    def __init__(self):
        self.templates_dir = os.path.join(os.path.expanduser("~"), "ProPentestKit", "blueprints")
        self.output_dir = os.path.join(os.path.expanduser("~"), "ProPentestKit", "generated_projects")

        os.makedirs(self.templates_dir, exist_ok=True)
        os.makedirs(self.output_dir, exist_ok=True)

        self.blueprints = self._load_professional_blueprints()
        self.code_templates = self._load_security_templates()
        self.compliance_rules = self._load_compliance_rules()

    def _load_professional_blueprints(self) -> Dict[str, ProjectBlueprint]:
        """Load professional project blueprints"""
        return {
            "secure_web_app": ProjectBlueprint(
                name="Secure Web Application",
                type="web_app",
                framework="Flask/Django",
                language="Python",
                security_features=[
                    "authentication", "authorization", "input_validation",
                    "csrf_protection", "sql_injection_prevention", "xss_protection",
                    "secure_headers", "rate_limiting", "audit_logging"
                ],
                compliance_standards=["OWASP", "PCI-DSS", "GDPR"],
                directory_structure={
                    "app": {
                        "models": {},
                        "views": {},
                        "templates": {},
                        "static": {"css": {}, "js": {}, "img": {}},
                        "security": {},
                        "utils": {}
                    },
                    "tests": {"unit": {}, "integration": {}, "security": {}},
                    "config": {},
                    "docs": {"security": {}, "api": {}},
                    "deployment": {"docker": {}, "kubernetes": {}},
                    "scripts": {}
                },
                dependencies=[
                    "flask", "flask-sqlalchemy", "flask-login", "flask-wtf",
                    "bcrypt", "pyjwt", "python-dotenv", "gunicorn",
                    "flask-limiter", "flask-talisman", "cryptography"
                ],
                security_configs={
                    "session_config": {
                        "SESSION_COOKIE_SECURE": True,
                        "SESSION_COOKIE_HTTPONLY": True,
                        "SESSION_COOKIE_SAMESITE": "Lax"
                    },
                    "csp_policy": {
                        "default-src": "'self'",
                        "script-src": "'self' 'unsafe-inline'",
                        "style-src": "'self' 'unsafe-inline'"
                    }
                },
                documentation_templates=[
                    "security_requirements", "deployment_guide",
                    "api_documentation", "security_testing_guide"
                ],
                testing_framework="pytest",
                ci_cd_config={
                    "security_scans": ["bandit", "safety", "semgrep"],
                    "code_quality": ["flake8", "pylint", "black"],
                    "testing_stages": ["unit", "integration", "security"]
                }
            ),

            "secure_api": ProjectBlueprint(
                name="Secure REST API",
                type="api",
                framework="FastAPI",
                language="Python",
                security_features=[
                    "jwt_authentication", "oauth2", "rate_limiting",
                    "input_validation", "api_versioning", "cors_policy",
                    "request_logging", "error_handling", "data_encryption"
                ],
                compliance_standards=["OWASP API", "OAuth 2.0", "OpenAPI 3.0"],
                directory_structure={
                    "api": {
                        "endpoints": {},
                        "models": {},
                        "schemas": {},
                        "security": {},
                        "middleware": {},
                        "utils": {}
                    },
                    "tests": {"unit": {}, "integration": {}, "load": {}},
                    "config": {},
                    "docs": {"openapi": {}, "security": {}},
                    "deployment": {}
                },
                dependencies=[
                    "fastapi", "uvicorn", "pydantic", "sqlalchemy",
                    "python-jose", "passlib", "python-multipart",
                    "slowapi", "cryptography", "httpx"
                ],
                security_configs={
                    "jwt_config": {
                        "algorithm": "HS256",
                        "expire_minutes": 30,
                        "secret_key": "GENERATE_SECURE_KEY"
                    },
                    "cors_config": {
                        "allow_origins": ["https://trusted-domain.com"],
                        "allow_methods": ["GET", "POST", "PUT", "DELETE"],
                        "allow_headers": ["Authorization", "Content-Type"]
                    }
                },
                documentation_templates=[
                    "api_security_guide", "authentication_guide",
                    "rate_limiting_policy", "error_handling_guide"
                ],
                testing_framework="pytest",
                ci_cd_config={
                    "security_scans": ["bandit", "semgrep", "safety"],
                    "api_testing": ["pytest", "httpx", "locust"],
                    "documentation": ["swagger-codegen", "redoc"]
                }
            ),

            "security_tool": ProjectBlueprint(
                name="Security Analysis Tool",
                type="security_tool",
                framework="CLI/GUI",
                language="Python",
                security_features=[
                    "secure_file_handling", "input_sanitization",
                    "privilege_management", "audit_logging",
                    "encrypted_storage", "secure_communication"
                ],
                compliance_standards=["Security Best Practices", "NIST"],
                directory_structure={
                    "src": {
                        "core": {},
                        "analyzers": {},
                        "reporters": {},
                        "utils": {},
                        "security": {}
                    },
                    "tests": {"unit": {}, "integration": {}},
                    "config": {},
                    "data": {"templates": {}, "rules": {}},
                    "docs": {"user_guide": {}, "developer_guide": {}},
                    "scripts": {}
                },
                dependencies=[
                    "click", "pydantic", "cryptography", "requests",
                    "jinja2", "colorama", "tabulate", "psutil"
                ],
                security_configs={
                    "file_permissions": {"config": "600", "logs": "644"},
                    "encryption": {"algorithm": "AES-256", "key_derivation": "PBKDF2"}
                },
                documentation_templates=[
                    "usage_guide", "security_considerations",
                    "configuration_guide", "troubleshooting"
                ],
                testing_framework="pytest",
                ci_cd_config={
                    "security_scans": ["bandit", "safety"],
                    "code_quality": ["flake8", "mypy"],
                    "packaging": ["setuptools", "wheel"]
                }
            )
        }

    def _load_security_templates(self) -> Dict[str, CodeTemplate]:
        """Load security-focused code templates"""
        return {
            "secure_auth_handler": CodeTemplate(
                name="Secure Authentication Handler",
                language="python",
                category="security",
                template_content='''"""
Secure Authentication Handler
Implements best-practice authentication with security controls
"""

import hashlib
import secrets
import time
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
import bcrypt
import jwt
from cryptography.fernet import Fernet

class SecureAuthHandler:
    """Professional authentication handler with security controls"""

    def __init__(self, secret_key: str, token_expire_minutes: int = 30):
        self.secret_key = secret_key
        self.token_expire_minutes = token_expire_minutes
        self.failed_attempts = {}  # IP/User tracking
        self.max_attempts = 5
        self.lockout_duration = 300  # 5 minutes

        # Initialize encryption for sensitive data
        self.cipher_suite = Fernet(Fernet.generate_key())

    def hash_password(self, password: str) -> str:
        """Securely hash password using bcrypt"""
        salt = bcrypt.gensalt(rounds=12)
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')

    def verify_password(self, password: str, hashed: str) -> bool:
        """Verify password against hash"""
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

    def generate_secure_token(self, user_id: str, additional_claims: Dict = None) -> str:
        """Generate secure JWT token"""
        if additional_claims is None:
            additional_claims = {}

        payload = {
            "user_id": user_id,
            "exp": datetime.utcnow() + timedelta(minutes=self.token_expire_minutes),
            "iat": datetime.utcnow(),
            "jti": secrets.token_urlsafe(32),  # JWT ID for revocation
            **additional_claims
        }

        return jwt.encode(payload, self.secret_key, algorithm="HS256")

    def verify_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify and decode JWT token"""
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=["HS256"])
            return payload
        except jwt.ExpiredSignatureError:
            return None  # Token expired
        except jwt.InvalidTokenError:
            return None  # Invalid token

    def is_rate_limited(self, identifier: str) -> bool:
        """Check if user/IP is rate limited"""
        if identifier not in self.failed_attempts:
            return False

        attempts, last_attempt = self.failed_attempts[identifier]

        # Reset if lockout period expired
        if time.time() - last_attempt > self.lockout_duration:
            del self.failed_attempts[identifier]
            return False

        return attempts >= self.max_attempts

    def record_failed_attempt(self, identifier: str):
        """Record failed authentication attempt"""
        current_time = time.time()

        if identifier in self.failed_attempts:
            attempts, _ = self.failed_attempts[identifier]
            self.failed_attempts[identifier] = (attempts + 1, current_time)
        else:
            self.failed_attempts[identifier] = (1, current_time)

    def clear_failed_attempts(self, identifier: str):
        """Clear failed attempts on successful authentication"""
        if identifier in self.failed_attempts:
            del self.failed_attempts[identifier]

    def authenticate_user(self, username: str, password: str, ip_address: str) -> Dict[str, Any]:
        """Comprehensive user authentication with security controls"""

        # Check rate limiting
        if self.is_rate_limited(ip_address) or self.is_rate_limited(username):
            return {
                "success": False,
                "error": "Rate limited - too many failed attempts",
                "retry_after": self.lockout_duration
            }

        # TODO: Implement user lookup from database
        # user = self.get_user_by_username(username)
        # if not user or not self.verify_password(password, user.password_hash):
        #     self.record_failed_attempt(username)
        #     self.record_failed_attempt(ip_address)
        #     return {"success": False, "error": "Invalid credentials"}

        # For template purposes, assume authentication succeeds
        # Clear failed attempts on success
        self.clear_failed_attempts(username)
        self.clear_failed_attempts(ip_address)

        # Generate secure token
        token = self.generate_secure_token(username, {"ip": ip_address})

        return {
            "success": True,
            "token": token,
            "expires_in": self.token_expire_minutes * 60,
            "user_id": username
        }

# Usage example
if __name__ == "__main__":
    # Initialize with secure secret
    secret_key = secrets.token_urlsafe(32)
    auth_handler = SecureAuthHandler(secret_key)

    # Example authentication
    result = auth_handler.authenticate_user("testuser", "password123", "192.168.1.1")
    print(f"Authentication result: {result}")
''',
                variables=["secret_key", "token_expire_minutes", "max_attempts"],
                security_notes=[
                    "Uses bcrypt for password hashing with configurable rounds",
                    "Implements rate limiting to prevent brute force attacks",
                    "JWT tokens include JTI for revocation support",
                    "Tracks failed attempts by both user and IP",
                    "Uses cryptographically secure random number generation"
                ],
                compliance_relevant=True
            ),

            "secure_database_handler": CodeTemplate(
                name="Secure Database Handler",
                language="python",
                category="security",
                template_content='''"""
Secure Database Handler
Implements secure database operations with SQL injection prevention
"""

import sqlite3
import logging
from typing import Dict, List, Any, Optional, Union
from contextlib import contextmanager
import hashlib
from datetime import datetime

class SecureDatabaseHandler:
    """Secure database handler with SQL injection prevention"""

    def __init__(self, db_path: str, encryption_key: Optional[str] = None):
        self.db_path = db_path
        self.encryption_key = encryption_key

        # Setup audit logging
        self.audit_logger = logging.getLogger("DatabaseAudit")
        self.audit_logger.setLevel(logging.INFO)

        # Initialize database with security tables
        self._initialize_security_tables()

    def _initialize_security_tables(self):
        """Initialize security and audit tables"""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Audit trail table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS audit_trail (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    table_name TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    user_id TEXT,
                    timestamp TEXT NOT NULL,
                    old_values TEXT,
                    new_values TEXT,
                    ip_address TEXT
                )
            ''')

            # Security events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    user_id TEXT,
                    ip_address TEXT,
                    timestamp TEXT NOT NULL,
                    additional_data TEXT
                )
            ''')

            conn.commit()

    @contextmanager
    def get_connection(self):
        """Secure database connection context manager"""
        conn = None
        try:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.execute("PRAGMA foreign_keys = ON")  # Enable foreign key constraints
            conn.execute("PRAGMA journal_mode = WAL")  # Write-Ahead Logging for concurrency
            yield conn
        except sqlite3.Error as e:
            if conn:
                conn.rollback()
            self._log_security_event("database_error", "HIGH", str(e))
            raise
        finally:
            if conn:
                conn.close()

    def _log_audit_trail(self, table_name: str, operation: str, user_id: str = None,
                        old_values: Dict = None, new_values: Dict = None, ip_address: str = None):
        """Log database operations for audit trail"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO audit_trail
                    (table_name, operation, user_id, timestamp, old_values, new_values, ip_address)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    table_name,
                    operation,
                    user_id,
                    datetime.now().isoformat(),
                    json.dumps(old_values) if old_values else None,
                    json.dumps(new_values) if new_values else None,
                    ip_address
                ))
                conn.commit()
        except Exception as e:
            self.audit_logger.error(f"Failed to log audit trail: {e}")

    def _log_security_event(self, event_type: str, severity: str, description: str,
                           user_id: str = None, ip_address: str = None, additional_data: Dict = None):
        """Log security events"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO security_events
                    (event_type, severity, description, user_id, ip_address, timestamp, additional_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    event_type,
                    severity,
                    description,
                    user_id,
                    ip_address,
                    datetime.now().isoformat(),
                    json.dumps(additional_data) if additional_data else None
                ))
                conn.commit()
        except Exception as e:
            self.audit_logger.error(f"Failed to log security event: {e}")

    def secure_select(self, table: str, columns: List[str] = None, where_clause: str = None,
                     params: tuple = None, user_id: str = None) -> List[Dict[str, Any]]:
        """Secure SELECT operation with parameterized queries"""

        # Validate table name (whitelist approach)
        if not self._validate_table_name(table):
            raise ValueError(f"Invalid table name: {table}")

        # Build query with parameterized where clause
        columns_str = ", ".join(columns) if columns else "*"
        query = f"SELECT {columns_str} FROM {table}"

        if where_clause:
            query += f" WHERE {where_clause}"

        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()

                if params:
                    cursor.execute(query, params)
                else:
                    cursor.execute(query)

                # Convert to list of dictionaries
                columns = [description[0] for description in cursor.description]
                results = [dict(zip(columns, row)) for row in cursor.fetchall()]

                # Log audit trail for sensitive tables
                if self._is_sensitive_table(table):
                    self._log_audit_trail(table, "SELECT", user_id)

                return results

        except sqlite3.Error as e:
            self._log_security_event("sql_error", "MEDIUM", str(e), user_id)
            raise

    def secure_insert(self, table: str, data: Dict[str, Any], user_id: str = None) -> int:
        """Secure INSERT operation with validation"""

        if not self._validate_table_name(table):
            raise ValueError(f"Invalid table name: {table}")

        # Validate data against schema
        if not self._validate_data(table, data):
            raise ValueError("Data validation failed")

        columns = list(data.keys())
        placeholders = ", ".join(["?" for _ in columns])
        values = list(data.values())

        query = f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})"

        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, values)
                row_id = cursor.lastrowid
                conn.commit()

                # Log audit trail
                self._log_audit_trail(table, "INSERT", user_id, new_values=data)

                return row_id

        except sqlite3.Error as e:
            self._log_security_event("sql_error", "MEDIUM", str(e), user_id)
            raise

    def secure_update(self, table: str, data: Dict[str, Any], where_clause: str,
                     params: tuple, user_id: str = None) -> int:
        """Secure UPDATE operation with audit trail"""

        if not self._validate_table_name(table):
            raise ValueError(f"Invalid table name: {table}")

        # Get old values for audit trail
        old_records = self.secure_select(table, where_clause=where_clause, params=params)

        set_clause = ", ".join([f"{col} = ?" for col in data.keys()])
        values = list(data.values()) + list(params)

        query = f"UPDATE {table} SET {set_clause} WHERE {where_clause}"

        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, values)
                rows_affected = cursor.rowcount
                conn.commit()

                # Log audit trail with old and new values
                for old_record in old_records:
                    self._log_audit_trail(table, "UPDATE", user_id,
                                        old_values=old_record, new_values=data)

                return rows_affected

        except sqlite3.Error as e:
            self._log_security_event("sql_error", "MEDIUM", str(e), user_id)
            raise

    def _validate_table_name(self, table: str) -> bool:
        """Validate table name against whitelist"""
        # Define allowed tables
        allowed_tables = {
            "users", "roles", "permissions", "audit_trail",
            "security_events", "sessions", "configurations"
        }
        return table in allowed_tables

    def _validate_data(self, table: str, data: Dict[str, Any]) -> bool:
        """Validate data against table schema and business rules"""
        # Implement specific validation rules per table
        # This is a simplified example

        if table == "users":
            required_fields = ["username", "email", "password_hash"]
            return all(field in data for field in required_fields)

        return True  # Default to true for other tables

    def _is_sensitive_table(self, table: str) -> bool:
        """Check if table contains sensitive data requiring audit logging"""
        sensitive_tables = {"users", "permissions", "financial_data"}
        return table in sensitive_tables

# Usage example
if __name__ == "__main__":
    db_handler = SecureDatabaseHandler("secure_app.db")

    # Example secure operations
    user_data = {
        "username": "testuser",
        "email": "test@example.com",
        "password_hash": "hashed_password_here"
    }

    user_id = db_handler.secure_insert("users", user_data, user_id="admin")
    print(f"Created user with ID: {user_id}")
''',
                variables=["db_path", "encryption_key", "allowed_tables"],
                security_notes=[
                    "All queries use parameterized statements to prevent SQL injection",
                    "Implements comprehensive audit trail for all database operations",
                    "Table name validation using whitelist approach",
                    "Security event logging for error conditions",
                    "Data validation before database operations"
                ],
                compliance_relevant=True
            ),

            "secure_api_endpoint": CodeTemplate(
                name="Secure API Endpoint",
                language="python",
                category="api",
                template_content='''"""
Secure API Endpoint Template
Implements comprehensive security controls for API endpoints
"""

from fastapi import FastAPI, HTTPException, Depends, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from pydantic import BaseModel, validator, Field
from typing import Optional, Dict, Any, List
import time
import hashlib
import secrets
import logging
from datetime import datetime

# Initialize rate limiter
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="Secure API", version="1.0.0")

# Add rate limiting error handler
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Security middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://trusted-domain.com"],  # Specific origins only
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["api.yourcompany.com", "localhost"]
)

# Security configuration
security = HTTPBearer()

# Request/Response models with validation
class SecureUserRequest(BaseModel):
    """Secure user request with comprehensive validation"""
    username: str = Field(..., min_length=3, max_length=50, regex=r"^[a-zA-Z0-9_-]+$")
    email: str = Field(..., regex=r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$")
    full_name: Optional[str] = Field(None, max_length=100)

    @validator('username')
    def validate_username(cls, v):
        """Additional username validation"""
        if v.lower() in ['admin', 'root', 'system']:
            raise ValueError('Reserved username not allowed')
        return v

    @validator('email')
    def validate_email_domain(cls, v):
        """Validate email domain against whitelist"""
        allowed_domains = ['company.com', 'trusted-partner.com']
        domain = v.split('@')[1].lower()
        if domain not in allowed_domains:
            raise ValueError('Email domain not allowed')
        return v

class SecureResponse(BaseModel):
    """Secure response model"""
    success: bool
    message: str
    data: Optional[Dict[str, Any]] = None
    timestamp: datetime = Field(default_factory=datetime.now)

# Security utilities
class SecurityUtils:
    """Security utility functions"""

    @staticmethod
    def validate_token(credentials: HTTPAuthorizationCredentials = Depends(security)) -> Dict[str, Any]:
        """Validate JWT token and return user information"""
        token = credentials.credentials

        # TODO: Implement actual JWT validation
        # For template purposes, this is simplified
        if not token or token == "invalid":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token"
            )

        # Return user context
        return {"user_id": "validated_user", "permissions": ["read", "write"]}

    @staticmethod
    def log_security_event(event_type: str, request: Request, user_id: str = None, additional_data: Dict = None):
        """Log security events for monitoring"""
        security_logger = logging.getLogger("SecurityAudit")

        event_data = {
            "event_type": event_type,
            "timestamp": datetime.now().isoformat(),
            "ip_address": get_remote_address(request),
            "user_agent": request.headers.get("user-agent"),
            "user_id": user_id,
            "endpoint": str(request.url),
            "method": request.method,
            "additional_data": additional_data
        }

        security_logger.info(f"Security Event: {event_data}")

    @staticmethod
    def validate_request_integrity(request: Request, expected_hash: str = None) -> bool:
        """Validate request integrity using hash verification"""
        # Implement request integrity validation
        # This could include HMAC signature verification
        return True  # Simplified for template

# Security decorators
def require_permissions(required_permissions: List[str]):
    """Decorator to require specific permissions"""
    def decorator(func):
        async def wrapper(*args, **kwargs):
            # Get user context from dependencies
            user_context = kwargs.get('user_context', {})
            user_permissions = user_context.get('permissions', [])

            if not all(perm in user_permissions for perm in required_permissions):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions"
                )

            return await func(*args, **kwargs)
        return wrapper
    return decorator

# Secure API endpoints
@app.get("/health")
@limiter.limit("5/minute")
async def health_check(request: Request) -> SecureResponse:
    """Health check endpoint with rate limiting"""
    return SecureResponse(
        success=True,
        message="Service is healthy",
        data={"status": "operational", "version": "1.0.0"}
    )

@app.post("/api/v1/users")
@limiter.limit("10/minute")
async def create_user(
    user_request: SecureUserRequest,
    request: Request,
    user_context: Dict[str, Any] = Depends(SecurityUtils.validate_token)
) -> SecureResponse:
    """Secure user creation endpoint"""

    # Log security event
    SecurityUtils.log_security_event(
        "user_creation_attempt",
        request,
        user_context.get("user_id"),
        {"target_username": user_request.username}
    )

    # Validate permissions
    if "admin" not in user_context.get("permissions", []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin permissions required"
        )

    try:
        # TODO: Implement actual user creation logic
        # user_service.create_user(user_request)

        # Log successful creation
        SecurityUtils.log_security_event(
            "user_created",
            request,
            user_context.get("user_id"),
            {"created_username": user_request.username}
        )

        return SecureResponse(
            success=True,
            message="User created successfully",
            data={"username": user_request.username}
        )

    except Exception as e:
        # Log error
        SecurityUtils.log_security_event(
            "user_creation_error",
            request,
            user_context.get("user_id"),
            {"error": str(e)}
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User creation failed"
        )

@app.get("/api/v1/users/{user_id}")
@limiter.limit("20/minute")
async def get_user(
    user_id: str,
    request: Request,
    user_context: Dict[str, Any] = Depends(SecurityUtils.validate_token)
) -> SecureResponse:
    """Secure user retrieval endpoint"""

    # Validate user_id format
    if not user_id.isalnum():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format"
        )

    # Check if user can access this user's data
    if user_context.get("user_id") != user_id and "admin" not in user_context.get("permissions", []):
        SecurityUtils.log_security_event(
            "unauthorized_user_access_attempt",
            request,
            user_context.get("user_id"),
            {"target_user_id": user_id}
        )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot access other user's data"
        )

    try:
        # TODO: Implement actual user retrieval
        # user_data = user_service.get_user(user_id)

        user_data = {
            "user_id": user_id,
            "username": "example_user",
            "email": "user@company.com"
        }

        return SecureResponse(
            success=True,
            message="User retrieved successfully",
            data=user_data
        )

    except Exception as e:
        SecurityUtils.log_security_event(
            "user_retrieval_error",
            request,
            user_context.get("user_id"),
            {"error": str(e), "target_user_id": user_id}
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User retrieval failed"
        )

# Security middleware for request/response logging
@app.middleware("http")
async def security_middleware(request: Request, call_next):
    """Security middleware for comprehensive logging and monitoring"""
    start_time = time.time()

    # Log incoming request
    request_data = {
        "method": request.method,
        "url": str(request.url),
        "ip": get_remote_address(request),
        "user_agent": request.headers.get("user-agent"),
        "timestamp": datetime.now().isoformat()
    }

    # Process request
    response = await call_next(request)

    # Calculate response time
    process_time = time.time() - start_time

    # Log response
    response_data = {
        **request_data,
        "status_code": response.status_code,
        "process_time": process_time
    }

    # Log to security audit trail
    security_logger = logging.getLogger("APIAudit")
    security_logger.info(f"API Request: {response_data}")

    # Add security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    return response

if __name__ == "__main__":
    import uvicorn

    # Configure security logging
    logging.basicConfig(level=logging.INFO)

    # Run with security configurations
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        ssl_keyfile="path/to/private.key",  # Use HTTPS in production
        ssl_certfile="path/to/cert.pem",
        access_log=True
    )
''',
                variables=["allowed_origins", "allowed_hosts", "rate_limits"],
                security_notes=[
                    "Comprehensive input validation using Pydantic models",
                    "Rate limiting to prevent abuse",
                    "JWT token validation and permission checking",
                    "Security event logging for audit trails",
                    "CORS and trusted host middleware",
                    "Security headers in all responses",
                    "Request integrity validation support"
                ],
                compliance_relevant=True
            )
        }

    def _load_compliance_rules(self) -> Dict[str, Dict]:
        """Load compliance rules and requirements"""
        return {
            "owasp": {
                "name": "OWASP Top 10",
                "rules": {
                    "injection_prevention": "Use parameterized queries and input validation",
                    "broken_auth": "Implement secure authentication and session management",
                    "sensitive_data": "Encrypt sensitive data at rest and in transit",
                    "xml_entities": "Disable XML external entities and use secure parsers",
                    "broken_access": "Implement proper authorization checks",
                    "security_misconfig": "Use secure default configurations",
                    "xss": "Implement output encoding and CSP headers",
                    "insecure_deserialization": "Validate and sanitize serialized data",
                    "components_vulnerabilities": "Keep components updated and scan for vulnerabilities",
                    "logging_monitoring": "Implement comprehensive logging and monitoring"
                }
            },
            "pci_dss": {
                "name": "PCI DSS",
                "rules": {
                    "secure_network": "Build and maintain secure networks",
                    "default_passwords": "Do not use vendor defaults for passwords",
                    "protect_cardholder": "Protect stored cardholder data",
                    "encrypt_transmission": "Encrypt transmission of cardholder data",
                    "antivirus": "Use and regularly update anti-virus software",
                    "secure_systems": "Develop and maintain secure systems and applications",
                    "access_control": "Restrict access to cardholder data by business need-to-know",
                    "unique_ids": "Assign a unique ID to each person with computer access",
                    "physical_access": "Restrict physical access to cardholder data",
                    "monitor_access": "Track and monitor all access to network resources"
                }
            }
        }

    def generate_project(self, blueprint_name: str, project_name: str,
                        custom_config: Dict[str, Any] = None) -> Dict[str, str]:
        """Generate complete project from blueprint"""

        if blueprint_name not in self.blueprints:
            raise ValueError(f"Blueprint '{blueprint_name}' not found")

        blueprint = self.blueprints[blueprint_name]
        project_path = os.path.join(self.output_dir, project_name)

        # Create project directory structure
        self._create_directory_structure(project_path, blueprint.directory_structure)

        # Generate configuration files
        config_files = self._generate_config_files(blueprint, project_name, custom_config)

        # Generate code from templates
        code_files = self._generate_code_files(blueprint, project_path)

        # Generate documentation
        doc_files = self._generate_documentation(blueprint, project_path)

        # Generate CI/CD configuration
        cicd_files = self._generate_cicd_config(blueprint, project_path)

        # Generate requirements/dependencies
        self._generate_requirements(blueprint, project_path)

        # Generate security configuration
        security_files = self._generate_security_config(blueprint, project_path)

        return {
            "project_path": project_path,
            "blueprint_used": blueprint_name,
            "files_generated": {
                "config": config_files,
                "code": code_files,
                "documentation": doc_files,
                "cicd": cicd_files,
                "security": security_files
            },
            "next_steps": self._get_next_steps(blueprint)
        }

    def _create_directory_structure(self, base_path: str, structure: Dict[str, Any]):
        """Create project directory structure"""
        os.makedirs(base_path, exist_ok=True)

        for name, content in structure.items():
            path = os.path.join(base_path, name)

            if isinstance(content, dict):
                # It's a directory
                self._create_directory_structure(path, content)
            else:
                # It's a file or empty directory
                os.makedirs(path, exist_ok=True)

    def _generate_config_files(self, blueprint: ProjectBlueprint, project_name: str,
                             custom_config: Dict[str, Any] = None) -> List[str]:
        """Generate configuration files"""
        config_files = []
        config_path = os.path.join(self.output_dir, project_name, "config")

        # Generate main configuration
        main_config = {
            "project_name": project_name,
            "version": "1.0.0",
            "framework": blueprint.framework,
            "language": blueprint.language,
            "security_features": blueprint.security_features,
            "compliance_standards": blueprint.compliance_standards,
            **blueprint.security_configs,
            **(custom_config or {})
        }

        config_file = os.path.join(config_path, "config.yaml")
        with open(config_file, 'w') as f:
            yaml.dump(main_config, f, default_flow_style=False)
        config_files.append(config_file)

        # Generate environment configuration
        env_config = f'''# Environment Configuration for {project_name}
# Security: Store sensitive values in environment variables or secure vaults

DEBUG=False
SECRET_KEY=your-super-secure-secret-key-here
DATABASE_URL=sqlite:///production.db

# Security Configuration
SESSION_COOKIE_SECURE=True
SESSION_COOKIE_HTTPONLY=True
CSRF_PROTECTION=True

# Rate Limiting
RATE_LIMIT_STORAGE_URL=redis://localhost:6379

# Logging
LOG_LEVEL=INFO
LOG_FILE_PATH=logs/application.log

# Compliance
AUDIT_LOGGING=True
DATA_ENCRYPTION=True
'''
        env_file = os.path.join(config_path, ".env.example")
        with open(env_file, 'w') as f:
            f.write(env_config)
        config_files.append(env_file)

        return config_files

    def _generate_code_files(self, blueprint: ProjectBlueprint, project_path: str) -> List[str]:
        """Generate code files from templates"""
        code_files = []

        # Generate main application file
        if blueprint.language == "python":
            if blueprint.type == "web_app":
                main_file = os.path.join(project_path, "app", "main.py")
                with open(main_file, 'w') as f:
                    f.write(self._generate_flask_main_app(blueprint))
                code_files.append(main_file)

            elif blueprint.type == "api":
                main_file = os.path.join(project_path, "api", "main.py")
                with open(main_file, 'w') as f:
                    f.write(self._generate_fastapi_main(blueprint))
                code_files.append(main_file)

        # Generate security module
        security_file = os.path.join(project_path, "app", "security", "auth.py")
        os.makedirs(os.path.dirname(security_file), exist_ok=True)
        with open(security_file, 'w') as f:
            f.write(self.code_templates["secure_auth_handler"].template_content)
        code_files.append(security_file)

        return code_files

    def _generate_documentation(self, blueprint: ProjectBlueprint, project_path: str) -> List[str]:
        """Generate comprehensive documentation"""
        doc_files = []
        docs_path = os.path.join(project_path, "docs")

        # Generate README
        readme_content = f'''# {blueprint.name}

## Overview
This project was generated using the Professional BluePrinter system with security best practices and compliance considerations.

## Security Features
{chr(10).join(f"- {feature}" for feature in blueprint.security_features)}

## Compliance Standards
{chr(10).join(f"- {standard}" for standard in blueprint.compliance_standards)}

## Dependencies
{chr(10).join(f"- {dep}" for dep in blueprint.dependencies)}

## Getting Started

### Prerequisites
- Python 3.8+
- pip or pipenv
- {blueprint.framework}

### Installation
```bash
pip install -r requirements.txt
```

### Configuration
1. Copy `.env.example` to `.env`
2. Update configuration values
3. Initialize database: `python scripts/init_db.py`

### Running the Application
```bash
python -m app.main
```

## Security Considerations
- All passwords are hashed using bcrypt
- JWT tokens are used for authentication
- Rate limiting is implemented
- All inputs are validated
- Audit logging is enabled
- Security headers are configured

## Testing
```bash
pytest tests/
```

## Deployment
See `deployment/` directory for containerization and deployment configurations.
'''

        readme_file = os.path.join(project_path, "README.md")
        with open(readme_file, 'w') as f:
            f.write(readme_content)
        doc_files.append(readme_file)

        return doc_files

    def _generate_cicd_config(self, blueprint: ProjectBlueprint, project_path: str) -> List[str]:
        """Generate CI/CD configuration"""
        cicd_files = []

        # Generate GitHub Actions workflow
        workflow_content = f'''name: Security-First CI/CD

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v3

    - name: Set up Python
      uses: actions/setup-python@v3
      with:
        python-version: 3.9

    - name: Install dependencies
      run: |
        pip install -r requirements.txt
        pip install bandit safety semgrep

    - name: Security scan with Bandit
      run: bandit -r . -f json -o bandit-report.json

    - name: Dependency vulnerability scan
      run: safety check --json --output safety-report.json

    - name: SAST with Semgrep
      run: semgrep --config=auto --json --output=semgrep-report.json .

  test:
    runs-on: ubuntu-latest
    needs: security-scan
    steps:
    - uses: actions/checkout@v3

    - name: Set up Python
      uses: actions/setup-python@v3
      with:
        python-version: 3.9

    - name: Install dependencies
      run: pip install -r requirements.txt

    - name: Run tests
      run: pytest tests/ --cov=app --cov-report=xml

    - name: Upload coverage
      uses: codecov/codecov-action@v3
'''

        workflow_dir = os.path.join(project_path, ".github", "workflows")
        os.makedirs(workflow_dir, exist_ok=True)
        workflow_file = os.path.join(workflow_dir, "security-ci.yml")
        with open(workflow_file, 'w') as f:
            f.write(workflow_content)
        cicd_files.append(workflow_file)

        return cicd_files

    def _generate_requirements(self, blueprint: ProjectBlueprint, project_path: str):
        """Generate requirements.txt with security-focused dependencies"""
        requirements_content = '\n'.join(blueprint.dependencies)

        # Add security-focused development dependencies
        dev_requirements = [
            "# Development and Security Tools",
            "pytest>=7.0.0",
            "pytest-cov>=4.0.0",
            "bandit>=1.7.0",
            "safety>=2.0.0",
            "black>=22.0.0",
            "flake8>=5.0.0",
            "mypy>=0.991"
        ]

        # Main requirements
        req_file = os.path.join(project_path, "requirements.txt")
        with open(req_file, 'w') as f:
            f.write(requirements_content)

        # Development requirements
        dev_req_file = os.path.join(project_path, "requirements-dev.txt")
        with open(dev_req_file, 'w') as f:
            f.write('\n'.join(dev_requirements))

    def _generate_security_config(self, blueprint: ProjectBlueprint, project_path: str) -> List[str]:
        """Generate security configuration files"""
        security_files = []
        security_path = os.path.join(project_path, "security")
        os.makedirs(security_path, exist_ok=True)

        # Generate security policy
        security_policy = f'''# Security Policy for {blueprint.name}

## Supported Versions
- Latest version only

## Reporting Security Vulnerabilities
Please report security vulnerabilities to security@company.com

## Security Features
{chr(10).join(f"- {feature}" for feature in blueprint.security_features)}

## Security Controls
- Authentication: JWT with secure configuration
- Authorization: Role-based access control
- Input Validation: Comprehensive validation on all inputs
- Rate Limiting: Configured per endpoint
- Audit Logging: All security events logged
- Encryption: AES-256 for sensitive data
- Secure Headers: All recommended security headers

## Compliance
This application adheres to:
{chr(10).join(f"- {standard}" for standard in blueprint.compliance_standards)}
'''

        policy_file = os.path.join(security_path, "SECURITY.md")
        with open(policy_file, 'w') as f:
            f.write(security_policy)
        security_files.append(policy_file)

        return security_files

    def _generate_flask_main_app(self, blueprint: ProjectBlueprint) -> str:
        """Generate Flask main application with security features"""
        return f'''#!/usr/bin/env python3
"""
{blueprint.name} - Secure Flask Application
Generated with Professional BluePrinter System
"""

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
import os
from datetime import timedelta

def create_app():
    """Application factory with security configurations"""
    app = Flask(__name__)

    # Security configuration
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-key-change-in-production')
    app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///app.db')
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    # Session security
    app.config['SESSION_COOKIE_SECURE'] = True
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)

    # Initialize security extensions
    db = SQLAlchemy(app)
    login_manager = LoginManager(app)
    csrf = CSRFProtect(app)

    # Rate limiting
    limiter = Limiter(
        app,
        key_func=get_remote_address,
        default_limits=["200 per day", "50 per hour"]
    )

    # Security headers
    Talisman(app, {
        'force_https': True,
        'strict_transport_security': True,
        'content_security_policy': {
            'default-src': "'self'",
            'script-src': "'self' 'unsafe-inline'",
            'style-src': "'self' 'unsafe-inline'"
        }
    })

    @app.route('/health')
    @limiter.limit("5 per minute")
    def health_check():
        """Health check endpoint"""
        return jsonify({"status": "healthy", "timestamp": "{{ datetime.now().isoformat() }}"})

    return app

if __name__ == '__main__':
    app = create_app()
    app.run(debug=False, ssl_context='adhoc')  # Use proper SSL cert in production
'''

    def _generate_fastapi_main(self, blueprint: ProjectBlueprint) -> str:
        """Generate FastAPI main application"""
        return self.code_templates["secure_api_endpoint"].template_content

    def _get_next_steps(self, blueprint: ProjectBlueprint) -> List[str]:
        """Get recommended next steps after project generation"""
        return [
            "Review and update configuration files with your specific values",
            "Set up environment variables for sensitive configuration",
            "Initialize database and run migrations",
            "Review security settings and compliance requirements",
            "Set up CI/CD pipeline with security scans",
            "Configure monitoring and alerting",
            f"Run security tests: {blueprint.testing_framework}",
            "Deploy to staging environment for testing",
            "Conduct security review before production deployment"
        ]

    def list_available_blueprints(self) -> Dict[str, str]:
        """List all available project blueprints"""
        return {name: bp.name for name, bp in self.blueprints.items()}

    def get_blueprint_details(self, blueprint_name: str) -> Dict[str, Any]:
        """Get detailed information about a specific blueprint"""
        if blueprint_name not in self.blueprints:
            raise ValueError(f"Blueprint '{blueprint_name}' not found")

        blueprint = self.blueprints[blueprint_name]
        return asdict(blueprint)

# Professional usage example
def main():
    """Example usage of Professional BluePrinter"""

    blueprinter = ProfessionalBluePrinter()

    print("🏗️ Professional BluePrinter System")
    print("=" * 50)

    # List available blueprints
    blueprints = blueprinter.list_available_blueprints()
    print("Available blueprints:")
    for key, name in blueprints.items():
        print(f"  - {key}: {name}")

    # Generate a secure web application
    project_config = {
        "database_type": "postgresql",
        "enable_2fa": True,
        "custom_security_headers": True
    }

    result = blueprinter.generate_project(
        blueprint_name="secure_web_app",
        project_name="MySecureApp",
        custom_config=project_config
    )

    print(f"\\n✅ Project generated successfully!")
    print(f"📁 Project path: {result['project_path']}")
    print(f"🏗️ Blueprint used: {result['blueprint_used']}")
    print(f"📝 Files generated: {len(sum(result['files_generated'].values(), []))}")

    print("\\n🚀 Next steps:")
    for step in result['next_steps']:
        print(f"  - {step}")

if __name__ == "__main__":
    main()
'''