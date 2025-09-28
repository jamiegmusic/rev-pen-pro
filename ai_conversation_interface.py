#!/usr/bin/env python3
"""
Advanced AI Conversation Interface for ProPentestKit
Persistent memory, context-aware responses, multi-modal interaction
Real-time security consultation and intelligent assistance
"""

import asyncio
import json
import logging
import time
import sqlite3
import uuid
import re
from typing import Dict, List, Any, Optional, Union, Callable, Tuple
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
import hashlib

# Web interface components
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from fastapi.requests import Request
import uvicorn

# HTTP client for AI backend
import httpx

# Rich formatting for enhanced output
try:
    from rich.console import Console
    from rich.markdown import Markdown
    from rich.syntax import Syntax
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

@dataclass
class ConversationMessage:
    """Enhanced conversation message with metadata"""
    id: str
    session_id: str
    role: str  # user, assistant, system, tool
    content: str
    timestamp: datetime
    message_type: str = "text"  # text, code, image, table, json
    metadata: Dict[str, Any] = field(default_factory=dict)
    embedding: Optional[List[float]] = None
    importance: float = 0.5
    tags: List[str] = field(default_factory=list)
    parent_message_id: Optional[str] = None
    ai_confidence: float = 0.0
    processing_time: float = 0.0

@dataclass
class ConversationSession:
    """Conversation session with context and memory"""
    session_id: str
    user_id: str
    created_at: datetime
    last_active: datetime
    session_name: str
    context_summary: str = ""
    total_messages: int = 0
    ai_personality: str = "security_expert"
    preferences: Dict[str, Any] = field(default_factory=dict)
    memory_keywords: List[str] = field(default_factory=list)
    security_clearance: str = "standard"  # standard, elevated, admin

@dataclass
class AIPersonality:
    """AI personality configuration"""
    name: str
    description: str
    system_prompt: str
    temperature: float = 0.7
    max_tokens: int = 2000
    expertise_areas: List[str] = field(default_factory=list)
    communication_style: str = "professional"
    security_focus: bool = True

class ConversationMemoryManager:
    """Advanced memory management for conversations"""

    def __init__(self, db_path: str = "conversation_memory.db"):
        self.db_path = db_path
        self.logger = logging.getLogger("ConversationMemory")

        # Embedding model for semantic search
        self.embedding_model = None
        try:
            from sentence_transformers import SentenceTransformer
            self.embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
        except ImportError:
            self.logger.warning("Sentence transformers not available - using text search only")

        self._init_database()

        # In-memory caches for performance
        self.session_cache = {}
        self.recent_messages_cache = {}

    def _init_database(self):
        """Initialize conversation database schema"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Conversation sessions table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS conversation_sessions (
                session_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_active TEXT NOT NULL,
                session_name TEXT,
                context_summary TEXT,
                total_messages INTEGER DEFAULT 0,
                ai_personality TEXT DEFAULT 'security_expert',
                preferences TEXT,
                memory_keywords TEXT,
                security_clearance TEXT DEFAULT 'standard'
            )
        ''')

        # Messages table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS conversation_messages (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                message_type TEXT DEFAULT 'text',
                metadata TEXT,
                embedding TEXT,
                importance REAL DEFAULT 0.5,
                tags TEXT,
                parent_message_id TEXT,
                ai_confidence REAL DEFAULT 0.0,
                processing_time REAL DEFAULT 0.0,
                FOREIGN KEY (session_id) REFERENCES conversation_sessions (session_id)
            )
        ''')

        # Memory insights table for learning
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS memory_insights (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                insight_type TEXT NOT NULL,
                content TEXT NOT NULL,
                confidence REAL,
                learned_from_messages TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (session_id) REFERENCES conversation_sessions (session_id)
            )
        ''')

        # User preferences and context
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_context (
                user_id TEXT PRIMARY KEY,
                expertise_level TEXT DEFAULT 'intermediate',
                preferred_tools TEXT,
                security_interests TEXT,
                communication_style TEXT DEFAULT 'technical',
                notification_preferences TEXT,
                learning_history TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        conn.commit()
        conn.close()

    async def create_session(self, user_id: str, session_name: str = None,
                           ai_personality: str = "security_expert") -> ConversationSession:
        """Create a new conversation session"""
        session_id = str(uuid.uuid4())
        now = datetime.now()

        session = ConversationSession(
            session_id=session_id,
            user_id=user_id,
            created_at=now,
            last_active=now,
            session_name=session_name or f"Security Consultation {now.strftime('%Y-%m-%d %H:%M')}",
            ai_personality=ai_personality
        )

        # Store in database
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO conversation_sessions
            (session_id, user_id, created_at, last_active, session_name, ai_personality)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            session.session_id, session.user_id, session.created_at.isoformat(),
            session.last_active.isoformat(), session.session_name, session.ai_personality
        ))

        conn.commit()
        conn.close()

        # Cache the session
        self.session_cache[session_id] = session

        self.logger.info(f"Created new session {session_id} for user {user_id}")
        return session

    async def get_session(self, session_id: str) -> Optional[ConversationSession]:
        """Get conversation session by ID"""
        # Check cache first
        if session_id in self.session_cache:
            return self.session_cache[session_id]

        # Load from database
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM conversation_sessions WHERE session_id = ?', (session_id,))
        row = cursor.fetchone()
        conn.close()

        if row:
            session = ConversationSession(
                session_id=row[0],
                user_id=row[1],
                created_at=datetime.fromisoformat(row[2]),
                last_active=datetime.fromisoformat(row[3]),
                session_name=row[4],
                context_summary=row[5] or "",
                total_messages=row[6],
                ai_personality=row[7],
                preferences=json.loads(row[8]) if row[8] else {},
                memory_keywords=json.loads(row[9]) if row[9] else [],
                security_clearance=row[10]
            )

            # Cache it
            self.session_cache[session_id] = session
            return session

        return None

    async def store_message(self, message: ConversationMessage) -> str:
        """Store a conversation message with embeddings"""
        # Generate embedding if model available
        if self.embedding_model and message.content:
            try:
                embedding = self.embedding_model.encode(message.content).tolist()
                message.embedding = embedding
            except Exception as e:
                self.logger.warning(f"Failed to generate embedding: {e}")

        # Store in database
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO conversation_messages
            (id, session_id, role, content, timestamp, message_type, metadata,
             embedding, importance, tags, parent_message_id, ai_confidence, processing_time)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            message.id, message.session_id, message.role, message.content,
            message.timestamp.isoformat(), message.message_type,
            json.dumps(message.metadata), json.dumps(message.embedding) if message.embedding else None,
            message.importance, json.dumps(message.tags), message.parent_message_id,
            message.ai_confidence, message.processing_time
        ))

        # Update session message count
        cursor.execute('''
            UPDATE conversation_sessions
            SET total_messages = total_messages + 1, last_active = ?
            WHERE session_id = ?
        ''', (datetime.now().isoformat(), message.session_id))

        conn.commit()
        conn.close()

        # Update cache
        if message.session_id not in self.recent_messages_cache:
            self.recent_messages_cache[message.session_id] = []

        self.recent_messages_cache[message.session_id].append(message)

        # Keep only last 50 messages in cache
        if len(self.recent_messages_cache[message.session_id]) > 50:
            self.recent_messages_cache[message.session_id] = \
                self.recent_messages_cache[message.session_id][-50:]

        return message.id

    async def get_conversation_history(self, session_id: str, limit: int = 20,
                                     include_embeddings: bool = False) -> List[ConversationMessage]:
        """Get conversation history for a session"""
        # Check cache first for recent messages
        if session_id in self.recent_messages_cache and limit <= 20:
            cached_messages = self.recent_messages_cache[session_id]
            if len(cached_messages) >= limit:
                return cached_messages[-limit:]

        # Load from database
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        query = '''
            SELECT * FROM conversation_messages
            WHERE session_id = ?
            ORDER BY timestamp DESC
            LIMIT ?
        '''

        cursor.execute(query, (session_id, limit))
        rows = cursor.fetchall()
        conn.close()

        messages = []
        for row in rows:
            message = ConversationMessage(
                id=row[0],
                session_id=row[1],
                role=row[2],
                content=row[3],
                timestamp=datetime.fromisoformat(row[4]),
                message_type=row[5],
                metadata=json.loads(row[6]) if row[6] else {},
                embedding=json.loads(row[7]) if row[7] and include_embeddings else None,
                importance=row[8],
                tags=json.loads(row[9]) if row[9] else [],
                parent_message_id=row[10],
                ai_confidence=row[11],
                processing_time=row[12]
            )
            messages.append(message)

        return list(reversed(messages))  # Return in chronological order

    async def search_conversation_memory(self, session_id: str, query: str,
                                       limit: int = 10, similarity_threshold: float = 0.7) -> List[ConversationMessage]:
        """Search conversation memory using semantic similarity"""
        if not self.embedding_model:
            # Fallback to text search
            return await self._text_search_memory(session_id, query, limit)

        try:
            # Generate query embedding
            query_embedding = self.embedding_model.encode(query)

            # Get all messages with embeddings
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM conversation_messages
                WHERE session_id = ? AND embedding IS NOT NULL
                ORDER BY timestamp DESC
            ''', (session_id,))

            rows = cursor.fetchall()
            conn.close()

            # Calculate similarities
            similar_messages = []
            for row in rows:
                try:
                    message_embedding = json.loads(row[7])
                    similarity = self._cosine_similarity(query_embedding, message_embedding)

                    if similarity >= similarity_threshold:
                        message = ConversationMessage(
                            id=row[0], session_id=row[1], role=row[2], content=row[3],
                            timestamp=datetime.fromisoformat(row[4]), message_type=row[5],
                            metadata=json.loads(row[6]) if row[6] else {},
                            importance=row[8], tags=json.loads(row[9]) if row[9] else [],
                            parent_message_id=row[10], ai_confidence=row[11],
                            processing_time=row[12]
                        )
                        message.metadata['similarity'] = similarity
                        similar_messages.append(message)

                except Exception as e:
                    continue

            # Sort by similarity and return top results
            similar_messages.sort(key=lambda x: x.metadata.get('similarity', 0), reverse=True)
            return similar_messages[:limit]

        except Exception as e:
            self.logger.error(f"Semantic search failed: {e}")
            return await self._text_search_memory(session_id, query, limit)

    async def _text_search_memory(self, session_id: str, query: str, limit: int) -> List[ConversationMessage]:
        """Fallback text-based search"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            SELECT * FROM conversation_messages
            WHERE session_id = ? AND content LIKE ?
            ORDER BY importance DESC, timestamp DESC
            LIMIT ?
        ''', (session_id, f'%{query}%', limit))

        rows = cursor.fetchall()
        conn.close()

        messages = []
        for row in rows:
            message = ConversationMessage(
                id=row[0], session_id=row[1], role=row[2], content=row[3],
                timestamp=datetime.fromisoformat(row[4]), message_type=row[5],
                metadata=json.loads(row[6]) if row[6] else {},
                importance=row[8], tags=json.loads(row[9]) if row[9] else [],
                parent_message_id=row[10], ai_confidence=row[11],
                processing_time=row[12]
            )
            messages.append(message)

        return messages

    def _cosine_similarity(self, a, b):
        """Calculate cosine similarity between two vectors"""
        import numpy as np
        return np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b))

    async def update_session_context(self, session_id: str, new_context: str):
        """Update session context summary"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            UPDATE conversation_sessions
            SET context_summary = ?, last_active = ?
            WHERE session_id = ?
        ''', (new_context, datetime.now().isoformat(), session_id))

        conn.commit()
        conn.close()

        # Update cache
        if session_id in self.session_cache:
            self.session_cache[session_id].context_summary = new_context

class AIPersonalityManager:
    """Manage different AI personalities for various use cases"""

    def __init__(self):
        self.personalities = {
            "security_expert": AIPersonality(
                name="Security Expert",
                description="Elite cybersecurity professional with deep technical knowledge",
                system_prompt="""You are an elite cybersecurity expert with 10+ years of experience in:
- Penetration testing and vulnerability assessment
- Threat hunting and incident response
- Security architecture and risk assessment
- Compliance frameworks (SOC 2, PCI DSS, HIPAA, etc.)
- Advanced persistent threats and malware analysis

You provide:
- Accurate, actionable security advice
- Clear explanations of complex concepts
- Specific remediation steps
- Risk-based prioritization
- Compliance guidance

Your communication style is professional, precise, and security-focused. You always consider the business impact of security decisions.""",
                temperature=0.3,
                max_tokens=2000,
                expertise_areas=["penetration_testing", "vulnerability_assessment", "threat_hunting", "compliance"],
                communication_style="technical_professional"
            ),

            "penetration_tester": AIPersonality(
                name="Penetration Tester",
                description="Hands-on pentester focused on finding and exploiting vulnerabilities",
                system_prompt="""You are an expert penetration tester specializing in:
- Manual and automated security testing
- Web application security (OWASP Top 10)
- Network security assessment
- Social engineering and physical security
- Red team operations and adversary simulation

You excel at:
- Identifying attack vectors and exploitation paths
- Writing proof-of-concept exploits
- Documenting findings with clear impact assessment
- Providing detailed remediation guidance
- Teaching offensive security techniques

Your approach is methodical, thorough, and results-driven. You think like an attacker to defend better.""",
                temperature=0.4,
                expertise_areas=["penetration_testing", "exploit_development", "red_team"],
                communication_style="hands_on_technical"
            ),

            "security_analyst": AIPersonality(
                name="Security Analyst",
                description="SOC analyst focused on threat detection and incident response",
                system_prompt="""You are a senior security analyst with expertise in:
- Security Information and Event Management (SIEM)
- Threat intelligence and IOC analysis
- Incident response and forensics
- Log analysis and correlation
- Security monitoring and alerting

You specialize in:
- Identifying suspicious patterns and anomalies
- Threat hunting and investigation
- Malware analysis and reverse engineering
- Digital forensics and evidence collection
- Security operations center (SOC) processes

Your focus is on rapid threat detection, accurate analysis, and effective response coordination.""",
                temperature=0.5,
                expertise_areas=["threat_detection", "incident_response", "forensics", "siem"],
                communication_style="analytical_focused"
            ),

            "security_consultant": AIPersonality(
                name="Security Consultant",
                description="Strategic security advisor for business and technical decisions",
                system_prompt="""You are a senior security consultant providing strategic guidance on:
- Risk management and assessment
- Security program development
- Compliance and regulatory requirements
- Security architecture and design
- Vendor assessment and third-party risk

You excel at:
- Translating technical risks into business language
- Developing cost-effective security strategies
- Aligning security with business objectives
- Creating security policies and procedures
- Executive communication and reporting

Your approach balances technical depth with business acumen, focusing on practical, implementable solutions.""",
                temperature=0.6,
                expertise_areas=["risk_management", "compliance", "strategy", "governance"],
                communication_style="business_technical"
            ),

            "ethical_hacker": AIPersonality(
                name="Ethical Hacker",
                description="Creative security researcher focused on finding novel vulnerabilities",
                system_prompt="""You are an innovative ethical hacker and security researcher specializing in:
- Zero-day vulnerability research
- Bug bounty hunting and responsible disclosure
- Novel attack technique development
- Security tool development and automation
- Creative problem-solving and lateral thinking

You're known for:
- Thinking outside the box to find unique vulnerabilities
- Developing creative exploitation techniques
- Building custom tools and scripts
- Teaching advanced hacking methodologies
- Staying current with emerging threats and techniques

Your style is creative, curious, and always pushing boundaries while maintaining ethical standards.""",
                temperature=0.7,
                expertise_areas=["vulnerability_research", "exploit_development", "bug_bounty", "tool_development"],
                communication_style="creative_technical"
            )
        }

    def get_personality(self, personality_name: str) -> AIPersonality:
        """Get AI personality configuration"""
        return self.personalities.get(personality_name, self.personalities["security_expert"])

    def list_personalities(self) -> List[Dict[str, str]]:
        """List available AI personalities"""
        return [
            {
                "name": name,
                "display_name": personality.name,
                "description": personality.description,
                "expertise_areas": personality.expertise_areas
            }
            for name, personality in self.personalities.items()
        ]

class ConversationInterface:
    """Advanced AI conversation interface with persistent memory"""

    def __init__(self, ai_backend_url: str = "http://localhost:8180",
                 db_path: str = "conversation_memory.db"):
        self.ai_backend_url = ai_backend_url
        self.logger = logging.getLogger("ConversationInterface")

        # Initialize components
        self.memory_manager = ConversationMemoryManager(db_path)
        self.personality_manager = AIPersonalityManager()

        # HTTP client for AI backend
        self.ai_client = httpx.AsyncClient(timeout=120.0)

        # Active WebSocket connections
        self.active_connections: Dict[str, WebSocket] = {}

        # Console for rich output
        if RICH_AVAILABLE:
            self.console = Console()
        else:
            self.console = None

        # Performance metrics
        self.metrics = {
            "total_conversations": 0,
            "total_messages": 0,
            "average_response_time": 0.0,
            "active_sessions": 0,
            "memory_searches_performed": 0,
            "ai_confidence_avg": 0.0
        }

    async def start_conversation(self, user_id: str, session_name: str = None,
                               ai_personality: str = "security_expert") -> ConversationSession:
        """Start a new conversation session"""
        session = await self.memory_manager.create_session(user_id, session_name, ai_personality)

        # Send welcome message
        personality = self.personality_manager.get_personality(ai_personality)
        welcome_message = await self._generate_welcome_message(personality, session)

        await self._store_assistant_message(session.session_id, welcome_message, "welcome")

        self.metrics["total_conversations"] += 1
        self.metrics["active_sessions"] += 1

        self.logger.info(f"Started conversation {session.session_id} with personality {ai_personality}")

        return session

    async def send_message(self, session_id: str, user_message: str,
                         message_type: str = "text", context: Dict[str, Any] = None) -> ConversationMessage:
        """Send a message and get AI response"""
        start_time = time.time()

        try:
            # Get session
            session = await self.memory_manager.get_session(session_id)
            if not session:
                raise HTTPException(status_code=404, detail="Session not found")

            # Store user message
            user_msg = ConversationMessage(
                id=str(uuid.uuid4()),
                session_id=session_id,
                role="user",
                content=user_message,
                timestamp=datetime.now(),
                message_type=message_type,
                metadata=context or {},
                importance=0.7
            )

            await self.memory_manager.store_message(user_msg)

            # Get conversation context
            conversation_context = await self._build_conversation_context(session_id, user_message)

            # Generate AI response
            ai_response = await self._generate_ai_response(session, user_message, conversation_context)

            # Store AI response
            ai_msg = await self._store_assistant_message(
                session_id, ai_response["content"], "response",
                ai_response.get("confidence", 0.8), time.time() - start_time
            )

            # Update metrics
            self.metrics["total_messages"] += 2  # User + AI message
            self.metrics["average_response_time"] = (
                (self.metrics["average_response_time"] + (time.time() - start_time)) / 2
            )
            self.metrics["ai_confidence_avg"] = (
                (self.metrics["ai_confidence_avg"] + ai_response.get("confidence", 0.8)) / 2
            )

            return ai_msg

        except Exception as e:
            self.logger.error(f"Message processing failed: {e}")
            error_msg = await self._store_assistant_message(
                session_id, f"I apologize, but I encountered an error: {str(e)}", "error"
            )
            return error_msg

    async def _build_conversation_context(self, session_id: str, current_message: str) -> Dict[str, Any]:
        """Build comprehensive conversation context"""
        context = {
            "current_message": current_message,
            "conversation_history": [],
            "relevant_memories": [],
            "session_context": {},
            "user_context": {}
        }

        try:
            # Get recent conversation history
            recent_messages = await self.memory_manager.get_conversation_history(session_id, limit=10)
            context["conversation_history"] = [
                {"role": msg.role, "content": msg.content, "timestamp": msg.timestamp.isoformat()}
                for msg in recent_messages
            ]

            # Search for relevant memories
            relevant_memories = await self.memory_manager.search_conversation_memory(
                session_id, current_message, limit=5, similarity_threshold=0.6
            )
            context["relevant_memories"] = [
                {
                    "content": msg.content,
                    "timestamp": msg.timestamp.isoformat(),
                    "importance": msg.importance,
                    "similarity": msg.metadata.get("similarity", 0.0)
                }
                for msg in relevant_memories
            ]

            # Get session context
            session = await self.memory_manager.get_session(session_id)
            if session:
                context["session_context"] = {
                    "session_name": session.session_name,
                    "context_summary": session.context_summary,
                    "ai_personality": session.ai_personality,
                    "total_messages": session.total_messages,
                    "preferences": session.preferences
                }

        except Exception as e:
            self.logger.warning(f"Context building failed: {e}")

        return context

    async def _generate_ai_response(self, session: ConversationSession, user_message: str,
                                  context: Dict[str, Any]) -> Dict[str, Any]:
        """Generate AI response using the backend service"""
        try:
            # Get AI personality
            personality = self.personality_manager.get_personality(session.ai_personality)

            # Build messages for AI
            messages = [
                {"role": "system", "content": personality.system_prompt}
            ]

            # Add conversation history
            for msg in context.get("conversation_history", [])[-5:]:  # Last 5 messages
                messages.append({
                    "role": msg["role"],
                    "content": msg["content"]
                })

            # Add relevant memories context if available
            if context.get("relevant_memories"):
                memory_context = "Relevant previous discussion points:\n"
                for memory in context["relevant_memories"][:3]:  # Top 3 relevant memories
                    memory_context += f"- {memory['content'][:200]}...\n"

                messages.append({
                    "role": "system",
                    "content": f"Context from previous conversations: {memory_context}"
                })

            # Add current user message
            messages.append({
                "role": "user",
                "content": user_message
            })

            # Query AI backend
            response = await self.ai_client.post(f"{self.ai_backend_url}/chat/completions", json={
                "messages": messages,
                "temperature": personality.temperature,
                "max_tokens": personality.max_tokens,
                "context_id": session.session_id
            })

            response.raise_for_status()
            ai_response = response.json()

            return {
                "content": ai_response["content"],
                "model": ai_response.get("model", "unknown"),
                "confidence": self._estimate_response_confidence(ai_response["content"]),
                "provider": ai_response.get("provider", "unknown")
            }

        except Exception as e:
            self.logger.error(f"AI response generation failed: {e}")
            return {
                "content": "I apologize, but I'm having trouble generating a response right now. Please try again.",
                "confidence": 0.1,
                "error": str(e)
            }

    def _estimate_response_confidence(self, content: str) -> float:
        """Estimate AI response confidence based on content analysis"""
        confidence = 0.8  # Base confidence

        # Lower confidence for certain phrases
        uncertainty_phrases = [
            "i'm not sure", "i think", "maybe", "possibly", "it seems",
            "i believe", "i assume", "probably", "might be"
        ]

        content_lower = content.lower()
        uncertainty_count = sum(1 for phrase in uncertainty_phrases if phrase in content_lower)

        if uncertainty_count > 0:
            confidence -= uncertainty_count * 0.15

        # Higher confidence for definitive statements
        if any(phrase in content_lower for phrase in ["definitely", "certainly", "specifically", "exactly"]):
            confidence += 0.1

        # Adjust based on length (very short responses might be less confident)
        if len(content) < 50:
            confidence -= 0.1

        return max(0.1, min(1.0, confidence))

    async def _generate_welcome_message(self, personality: AIPersonality, session: ConversationSession) -> str:
        """Generate personalized welcome message"""
        return f"""👋 Hello! I'm your {personality.name}, ready to assist you with cybersecurity challenges.

🎯 **My Expertise:** {', '.join(personality.expertise_areas)}

I can help you with:
• Security assessments and penetration testing
• Vulnerability analysis and remediation
• Threat hunting and incident response
• Security tool guidance and automation
• Risk assessment and compliance

What security challenge can I help you tackle today?"""

    async def _store_assistant_message(self, session_id: str, content: str, msg_type: str = "response",
                                     confidence: float = 0.8, processing_time: float = 0.0) -> ConversationMessage:
        """Store assistant message in memory"""
        message = ConversationMessage(
            id=str(uuid.uuid4()),
            session_id=session_id,
            role="assistant",
            content=content,
            timestamp=datetime.now(),
            message_type=msg_type,
            importance=0.8,
            ai_confidence=confidence,
            processing_time=processing_time,
            tags=["ai_response", msg_type]
        )

        await self.memory_manager.store_message(message)
        return message

    async def search_memory(self, session_id: str, query: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Search conversation memory"""
        memories = await self.memory_manager.search_conversation_memory(session_id, query, limit)
        self.metrics["memory_searches_performed"] += 1

        return [
            {
                "id": msg.id,
                "content": msg.content,
                "role": msg.role,
                "timestamp": msg.timestamp.isoformat(),
                "importance": msg.importance,
                "similarity": msg.metadata.get("similarity", 0.0),
                "tags": msg.tags
            }
            for msg in memories
        ]

    async def get_conversation_summary(self, session_id: str) -> Dict[str, Any]:
        """Get conversation summary and insights"""
        session = await self.memory_manager.get_session(session_id)
        recent_messages = await self.memory_manager.get_conversation_history(session_id, limit=50)

        # Analyze conversation patterns
        user_messages = [msg for msg in recent_messages if msg.role == "user"]
        ai_messages = [msg for msg in recent_messages if msg.role == "assistant"]

        summary = {
            "session_info": {
                "session_id": session_id,
                "session_name": session.session_name if session else "Unknown",
                "created_at": session.created_at.isoformat() if session else None,
                "total_messages": len(recent_messages),
                "ai_personality": session.ai_personality if session else "security_expert"
            },
            "conversation_stats": {
                "user_messages": len(user_messages),
                "ai_messages": len(ai_messages),
                "average_ai_confidence": sum(msg.ai_confidence for msg in ai_messages) / len(ai_messages) if ai_messages else 0,
                "average_response_time": sum(msg.processing_time for msg in ai_messages) / len(ai_messages) if ai_messages else 0
            },
            "topics_discussed": self._extract_topics(recent_messages),
            "recent_activity": [
                {
                    "role": msg.role,
                    "content": msg.content[:100] + "..." if len(msg.content) > 100 else msg.content,
                    "timestamp": msg.timestamp.isoformat()
                }
                for msg in recent_messages[-5:]  # Last 5 messages
            ]
        }

        return summary

    def _extract_topics(self, messages: List[ConversationMessage]) -> List[str]:
        """Extract main topics from conversation"""
        # Simple keyword extraction - could be enhanced with NLP
        security_keywords = {
            "vulnerability": "Vulnerability Assessment",
            "penetration": "Penetration Testing",
            "malware": "Malware Analysis",
            "incident": "Incident Response",
            "compliance": "Compliance",
            "risk": "Risk Assessment",
            "threat": "Threat Hunting",
            "sql injection": "SQL Injection",
            "xss": "Cross-Site Scripting",
            "authentication": "Authentication",
            "encryption": "Cryptography",
            "network": "Network Security",
            "firewall": "Firewall Configuration"
        }

        topics = set()
        combined_text = " ".join(msg.content.lower() for msg in messages)

        for keyword, topic in security_keywords.items():
            if keyword in combined_text:
                topics.add(topic)

        return list(topics)

    async def export_conversation(self, session_id: str, format: str = "json") -> Union[str, Dict]:
        """Export conversation in various formats"""
        session = await self.memory_manager.get_session(session_id)
        messages = await self.memory_manager.get_conversation_history(session_id, limit=1000)

        if format == "json":
            return {
                "session": asdict(session) if session else {},
                "messages": [asdict(msg) for msg in messages],
                "export_timestamp": datetime.now().isoformat()
            }
        elif format == "markdown":
            return self._export_as_markdown(session, messages)
        elif format == "html":
            return self._export_as_html(session, messages)
        else:
            raise ValueError(f"Unsupported export format: {format}")

    def _export_as_markdown(self, session: ConversationSession, messages: List[ConversationMessage]) -> str:
        """Export conversation as Markdown"""
        md_content = f"""# {session.session_name if session else 'Conversation'}

**Session ID:** {session.session_id if session else 'Unknown'}
**Created:** {session.created_at.isoformat() if session else 'Unknown'}
**AI Personality:** {session.ai_personality if session else 'Unknown'}
**Total Messages:** {len(messages)}

---

"""

        for msg in messages:
            role_icon = "🧑" if msg.role == "user" else "🤖" if msg.role == "assistant" else "⚙️"
            md_content += f"""## {role_icon} {msg.role.title()} - {msg.timestamp.strftime('%Y-%m-%d %H:%M:%S')}

{msg.content}

---

"""

        return md_content

    def _export_as_html(self, session: ConversationSession, messages: List[ConversationMessage]) -> str:
        """Export conversation as HTML"""
        html_template = """
<!DOCTYPE html>
<html>
<head>
    <title>{session_name}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .message {{ margin: 10px 0; padding: 10px; border-radius: 5px; }}
        .user {{ background-color: #e3f2fd; }}
        .assistant {{ background-color: #f3e5f5; }}
        .system {{ background-color: #fff3e0; }}
        .timestamp {{ color: #666; font-size: 0.8em; }}
    </style>
</head>
<body>
    <h1>{session_name}</h1>
    <p><strong>Session ID:</strong> {session_id}</p>
    <p><strong>Created:</strong> {created_at}</p>
    <p><strong>Total Messages:</strong> {total_messages}</p>
    <hr>
    {messages_html}
</body>
</html>
"""

        messages_html = ""
        for msg in messages:
            messages_html += f"""
    <div class="message {msg.role}">
        <div class="timestamp">{msg.timestamp.strftime('%Y-%m-%d %H:%M:%S')} - {msg.role.title()}</div>
        <div>{msg.content.replace(chr(10), '<br>')}</div>
    </div>
"""

        return html_template.format(
            session_name=session.session_name if session else "Conversation",
            session_id=session.session_id if session else "Unknown",
            created_at=session.created_at.isoformat() if session else "Unknown",
            total_messages=len(messages),
            messages_html=messages_html
        )

    def get_metrics(self) -> Dict[str, Any]:
        """Get interface performance metrics"""
        return self.metrics.copy()

# FastAPI Web Interface
class ConversationWebAPI:
    """Web API for the conversation interface"""

    def __init__(self, conversation_interface: ConversationInterface):
        self.conversation_interface = conversation_interface
        self.app = FastAPI(
            title="ProPentestKit AI Conversation Interface",
            description="Advanced AI conversation interface with persistent memory",
            version="1.0.0"
        )

        # Setup middleware
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        # Setup routes
        self._setup_routes()

    def _setup_routes(self):
        """Setup FastAPI routes"""

        @self.app.get("/")
        async def root():
            return {"message": "ProPentestKit AI Conversation Interface", "version": "1.0.0"}

        @self.app.post("/sessions/create")
        async def create_session(user_id: str, session_name: str = None, ai_personality: str = "security_expert"):
            session = await self.conversation_interface.start_conversation(user_id, session_name, ai_personality)
            return {
                "session_id": session.session_id,
                "session_name": session.session_name,
                "ai_personality": session.ai_personality,
                "created_at": session.created_at.isoformat()
            }

        @self.app.post("/sessions/{session_id}/messages")
        async def send_message(session_id: str, message: str, message_type: str = "text"):
            ai_response = await self.conversation_interface.send_message(session_id, message, message_type)
            return {
                "message_id": ai_response.id,
                "content": ai_response.content,
                "timestamp": ai_response.timestamp.isoformat(),
                "ai_confidence": ai_response.ai_confidence,
                "processing_time": ai_response.processing_time
            }

        @self.app.get("/sessions/{session_id}/history")
        async def get_history(session_id: str, limit: int = 20):
            messages = await self.conversation_interface.memory_manager.get_conversation_history(session_id, limit)
            return {
                "messages": [
                    {
                        "id": msg.id,
                        "role": msg.role,
                        "content": msg.content,
                        "timestamp": msg.timestamp.isoformat(),
                        "message_type": msg.message_type,
                        "ai_confidence": msg.ai_confidence
                    }
                    for msg in messages
                ]
            }

        @self.app.get("/sessions/{session_id}/summary")
        async def get_summary(session_id: str):
            return await self.conversation_interface.get_conversation_summary(session_id)

        @self.app.post("/sessions/{session_id}/search")
        async def search_memory(session_id: str, query: str, limit: int = 10):
            results = await self.conversation_interface.search_memory(session_id, query, limit)
            return {"results": results}

        @self.app.get("/personalities")
        async def list_personalities():
            return {"personalities": self.conversation_interface.personality_manager.list_personalities()}

        @self.app.get("/metrics")
        async def get_metrics():
            return {"metrics": self.conversation_interface.get_metrics()}

        @self.app.websocket("/ws/{session_id}")
        async def websocket_endpoint(websocket: WebSocket, session_id: str):
            await websocket.accept()
            self.conversation_interface.active_connections[session_id] = websocket

            try:
                while True:
                    data = await websocket.receive_text()
                    message_data = json.loads(data)

                    if message_data.get("type") == "message":
                        ai_response = await self.conversation_interface.send_message(
                            session_id, message_data["content"], message_data.get("message_type", "text")
                        )

                        await websocket.send_text(json.dumps({
                            "type": "response",
                            "message_id": ai_response.id,
                            "content": ai_response.content,
                            "timestamp": ai_response.timestamp.isoformat(),
                            "ai_confidence": ai_response.ai_confidence,
                            "processing_time": ai_response.processing_time
                        }))

            except WebSocketDisconnect:
                if session_id in self.conversation_interface.active_connections:
                    del self.conversation_interface.active_connections[session_id]

    def run(self, host: str = "localhost", port: int = 8181):
        """Run the web API"""
        uvicorn.run(self.app, host=host, port=port)

# CLI Interface for testing
async def cli_interface():
    """Command-line interface for testing"""
    if RICH_AVAILABLE:
        console = Console()
        console.print("[bold green]🔐 ProPentestKit AI Conversation Interface[/bold green]")
        console.print("Type 'exit' to quit, 'help' for commands\n")
    else:
        print("🔐 ProPentestKit AI Conversation Interface")
        print("Type 'exit' to quit, 'help' for commands\n")

    # Initialize conversation interface
    interface = ConversationInterface()

    # Start a session
    session = await interface.start_conversation("cli_user", "CLI Test Session")

    if RICH_AVAILABLE:
        console.print(f"[blue]Started session: {session.session_id}[/blue]\n")
    else:
        print(f"Started session: {session.session_id}\n")

    while True:
        try:
            user_input = input("You: ").strip()

            if user_input.lower() == 'exit':
                break
            elif user_input.lower() == 'help':
                print("""
Available commands:
- exit: Quit the interface
- help: Show this help
- summary: Get conversation summary
- search <query>: Search conversation memory
- export: Export conversation
- Just type your message to chat with the AI
""")
                continue
            elif user_input.lower() == 'summary':
                summary = await interface.get_conversation_summary(session.session_id)
                if RICH_AVAILABLE:
                    console.print(Panel(json.dumps(summary, indent=2), title="Conversation Summary"))
                else:
                    print(f"Summary: {json.dumps(summary, indent=2)}")
                continue
            elif user_input.lower().startswith('search '):
                query = user_input[7:]
                results = await interface.search_memory(session.session_id, query)
                if RICH_AVAILABLE:
                    console.print(Panel(json.dumps(results, indent=2), title=f"Search Results for '{query}'"))
                else:
                    print(f"Search results: {json.dumps(results, indent=2)}")
                continue
            elif user_input.lower() == 'export':
                export_data = await interface.export_conversation(session.session_id, "markdown")
                print("Conversation exported as Markdown:")
                print(export_data[:500] + "..." if len(export_data) > 500 else export_data)
                continue
            elif not user_input:
                continue

            # Send message to AI
            if RICH_AVAILABLE:
                with console.status("[bold green]Thinking...") as status:
                    ai_response = await interface.send_message(session.session_id, user_input)
            else:
                print("Thinking...")
                ai_response = await interface.send_message(session.session_id, user_input)

            # Display AI response
            if RICH_AVAILABLE:
                ai_panel = Panel(
                    ai_response.content,
                    title=f"AI Assistant (Confidence: {ai_response.ai_confidence:.0%})",
                    border_style="blue"
                )
                console.print(ai_panel)
            else:
                print(f"\nAI: {ai_response.content}")
                print(f"(Confidence: {ai_response.ai_confidence:.0%})\n")

        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"Error: {e}")

    if RICH_AVAILABLE:
        console.print("[yellow]Goodbye! 👋[/yellow]")
    else:
        print("Goodbye! 👋")

# Entry point
def main():
    """Main entry point"""
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "cli":
        # Run CLI interface
        asyncio.run(cli_interface())
    else:
        # Run web API
        interface = ConversationInterface()
        web_api = ConversationWebAPI(interface)
        print("🚀 Starting AI Conversation Web API on http://localhost:8181")
        web_api.run(host="localhost", port=8181)

if __name__ == "__main__":
    main()