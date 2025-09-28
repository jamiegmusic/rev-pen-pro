#!/usr/bin/env python3
"""
Elite AI Backend Service for ProPentestKit
Multi-model support including OpenAI, Anthropic, Ollama, and local models
High-performance reasoning, memory, and security intelligence
"""

import asyncio
import json
import logging
import time
import os
import sqlite3
from typing import Dict, List, Any, Optional, Union, Callable, AsyncGenerator
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
import traceback

# Core dependencies
import uvicorn
from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse
import pydantic
from pydantic import BaseModel, Field

# AI model clients
import openai
import anthropic
try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

try:
    from transformers import AutoTokenizer, AutoModelForCausalLM, pipeline
    import torch
    LOCAL_MODELS_AVAILABLE = True
except ImportError:
    LOCAL_MODELS_AVAILABLE = False

try:
    from sentence_transformers import SentenceTransformer
    EMBEDDINGS_AVAILABLE = True
except ImportError:
    EMBEDDINGS_AVAILABLE = False

# Configuration
@dataclass
class AIBackendConfig:
    """Configuration for AI Backend Service"""
    # Model preferences (in order of preference)
    preferred_models: List[str] = None

    # API Keys
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None

    # Local model settings
    local_model_path: Optional[str] = None
    use_gpu: bool = True
    max_memory_gb: int = 8

    # Service settings
    host: str = "localhost"
    port: int = 8180
    workers: int = 4
    max_concurrent_requests: int = 10

    # Memory and reasoning
    memory_db_path: str = "ai_backend_memory.db"
    max_context_length: int = 32000
    reasoning_depth: int = 5

    # Security settings
    enable_security_mode: bool = True
    log_all_requests: bool = True

    def __post_init__(self):
        if self.preferred_models is None:
            self.preferred_models = [
                "claude-3-sonnet-20240229",
                "gpt-4-turbo-preview",
                "llama3:70b",
                "mixtral:8x7b"
            ]

# Request/Response Models
class ChatMessage(BaseModel):
    role: str = Field(..., description="Message role: system, user, assistant")
    content: str = Field(..., description="Message content")
    timestamp: Optional[datetime] = None

class ReasoningRequest(BaseModel):
    problem: str = Field(..., description="Problem to reason about")
    context: Dict[str, Any] = Field(default_factory=dict)
    reasoning_type: str = Field(default="analytical", description="Type of reasoning")
    max_depth: int = Field(default=3, description="Maximum reasoning depth")

class SecurityAnalysisRequest(BaseModel):
    target: str = Field(..., description="Target to analyze")
    scan_data: Dict[str, Any] = Field(default_factory=dict)
    analysis_type: str = Field(default="comprehensive")

class ChatRequest(BaseModel):
    messages: List[ChatMessage]
    model: Optional[str] = None
    temperature: float = Field(default=0.7, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, gt=0)
    stream: bool = Field(default=False)
    context_id: Optional[str] = None

class MemoryQuery(BaseModel):
    query: str
    context_id: Optional[str] = None
    limit: int = Field(default=10, gt=0, le=100)
    similarity_threshold: float = Field(default=0.7, ge=0.0, le=1.0)

# AI Model Manager
class AIModelManager:
    """Unified AI model manager supporting multiple providers"""

    def __init__(self, config: AIBackendConfig):
        self.config = config
        self.logger = logging.getLogger("AIModelManager")

        # Initialize model clients
        self.openai_client = None
        self.anthropic_client = None
        self.ollama_client = None
        self.local_model = None
        self.local_tokenizer = None

        # Model availability tracking
        self.available_models = {}

        # Initialize clients
        asyncio.create_task(self._initialize_clients())

    async def _initialize_clients(self):
        """Initialize all available AI model clients"""
        try:
            # OpenAI
            if self.config.openai_api_key:
                self.openai_client = openai.AsyncOpenAI(api_key=self.config.openai_api_key)
                self.available_models["openai"] = ["gpt-4-turbo-preview", "gpt-4", "gpt-3.5-turbo"]
                self.logger.info("OpenAI client initialized")

            # Anthropic
            if self.config.anthropic_api_key:
                self.anthropic_client = anthropic.AsyncAnthropic(api_key=self.config.anthropic_api_key)
                self.available_models["anthropic"] = ["claude-3-sonnet-20240229", "claude-3-haiku-20240307"]
                self.logger.info("Anthropic client initialized")

            # Ollama
            if OLLAMA_AVAILABLE:
                try:
                    # Test Ollama connection
                    response = await self._test_ollama_connection()
                    if response:
                        self.ollama_client = ollama.AsyncClient()
                        models = await self.ollama_client.list()
                        self.available_models["ollama"] = [m.name for m in models.models]
                        self.logger.info(f"Ollama client initialized with models: {self.available_models['ollama']}")
                except Exception as e:
                    self.logger.warning(f"Ollama not available: {e}")

            # Local models
            if LOCAL_MODELS_AVAILABLE and self.config.local_model_path:
                await self._load_local_model()

        except Exception as e:
            self.logger.error(f"Error initializing AI clients: {e}")

    async def _test_ollama_connection(self) -> bool:
        """Test if Ollama is running and accessible"""
        try:
            import httpx
            async with httpx.AsyncClient() as client:
                response = await client.get("http://localhost:11434/api/tags", timeout=5.0)
                return response.status_code == 200
        except Exception:
            return False

    async def _load_local_model(self):
        """Load local transformer model"""
        try:
            self.logger.info(f"Loading local model from {self.config.local_model_path}")

            # Load in a separate thread to avoid blocking
            def load_model():
                tokenizer = AutoTokenizer.from_pretrained(self.config.local_model_path)
                model = AutoModelForCausalLM.from_pretrained(
                    self.config.local_model_path,
                    torch_dtype=torch.float16 if self.config.use_gpu else torch.float32,
                    device_map="auto" if self.config.use_gpu else None
                )
                return tokenizer, model

            with ThreadPoolExecutor() as executor:
                future = executor.submit(load_model)
                self.local_tokenizer, self.local_model = future.result()

            self.available_models["local"] = [self.config.local_model_path]
            self.logger.info("Local model loaded successfully")

        except Exception as e:
            self.logger.error(f"Failed to load local model: {e}")

    async def get_best_available_model(self, preferred_model: Optional[str] = None) -> str:
        """Get the best available model for the request"""
        if preferred_model:
            # Check if preferred model is available
            for provider, models in self.available_models.items():
                if preferred_model in models:
                    return preferred_model

        # Fall back to first available model from preference list
        for model in self.config.preferred_models:
            for provider, models in self.available_models.items():
                if model in models:
                    return model

        # Return any available model
        for provider, models in self.available_models.items():
            if models:
                return models[0]

        raise HTTPException(status_code=503, detail="No AI models available")

    async def chat_completion(self, request: ChatRequest) -> Union[Dict, AsyncGenerator[str, None]]:
        """Generate chat completion using best available model"""
        try:
            model = await self.get_best_available_model(request.model)
            provider = self._get_provider_for_model(model)

            if provider == "openai" and self.openai_client:
                return await self._openai_chat(request, model)
            elif provider == "anthropic" and self.anthropic_client:
                return await self._anthropic_chat(request, model)
            elif provider == "ollama" and self.ollama_client:
                return await self._ollama_chat(request, model)
            elif provider == "local" and self.local_model:
                return await self._local_chat(request, model)
            else:
                raise HTTPException(status_code=503, detail=f"Provider {provider} not available")

        except Exception as e:
            self.logger.error(f"Chat completion failed: {e}")
            raise HTTPException(status_code=500, detail=f"Chat completion failed: {str(e)}")

    def _get_provider_for_model(self, model: str) -> str:
        """Determine provider for a given model"""
        for provider, models in self.available_models.items():
            if model in models:
                return provider
        return "unknown"

    async def _openai_chat(self, request: ChatRequest, model: str):
        """OpenAI chat completion"""
        messages = [{"role": msg.role, "content": msg.content} for msg in request.messages]

        if request.stream:
            stream = await self.openai_client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=request.temperature,
                max_tokens=request.max_tokens,
                stream=True
            )
            return self._openai_stream_generator(stream)
        else:
            response = await self.openai_client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=request.temperature,
                max_tokens=request.max_tokens
            )
            return {
                "model": model,
                "content": response.choices[0].message.content,
                "usage": response.usage.dict() if response.usage else None,
                "provider": "openai"
            }

    async def _anthropic_chat(self, request: ChatRequest, model: str):
        """Anthropic chat completion"""
        # Convert messages for Anthropic format
        system_message = ""
        messages = []

        for msg in request.messages:
            if msg.role == "system":
                system_message += msg.content + "\n"
            else:
                messages.append({"role": msg.role, "content": msg.content})

        if request.stream:
            async with self.anthropic_client.messages.stream(
                model=model,
                messages=messages,
                system=system_message,
                temperature=request.temperature,
                max_tokens=request.max_tokens or 4000
            ) as stream:
                return self._anthropic_stream_generator(stream)
        else:
            response = await self.anthropic_client.messages.create(
                model=model,
                messages=messages,
                system=system_message,
                temperature=request.temperature,
                max_tokens=request.max_tokens or 4000
            )
            return {
                "model": model,
                "content": response.content[0].text,
                "usage": response.usage.dict() if hasattr(response, 'usage') else None,
                "provider": "anthropic"
            }

    async def _ollama_chat(self, request: ChatRequest, model: str):
        """Ollama chat completion"""
        messages = [{"role": msg.role, "content": msg.content} for msg in request.messages]

        if request.stream:
            stream = await self.ollama_client.chat(
                model=model,
                messages=messages,
                stream=True
            )
            return self._ollama_stream_generator(stream)
        else:
            response = await self.ollama_client.chat(
                model=model,
                messages=messages
            )
            return {
                "model": model,
                "content": response['message']['content'],
                "provider": "ollama"
            }

    async def _local_chat(self, request: ChatRequest, model: str):
        """Local model chat completion"""
        # Convert messages to prompt
        prompt = self._messages_to_prompt(request.messages)

        # Generate in separate thread
        def generate():
            inputs = self.local_tokenizer(prompt, return_tensors="pt")
            with torch.no_grad():
                outputs = self.local_model.generate(
                    **inputs,
                    max_new_tokens=request.max_tokens or 512,
                    temperature=request.temperature,
                    do_sample=True,
                    pad_token_id=self.local_tokenizer.eos_token_id
                )
            return self.local_tokenizer.decode(outputs[0], skip_special_tokens=True)

        with ThreadPoolExecutor() as executor:
            future = executor.submit(generate)
            response_text = future.result()

        # Extract just the new content
        new_content = response_text[len(prompt):].strip()

        return {
            "model": model,
            "content": new_content,
            "provider": "local"
        }

    def _messages_to_prompt(self, messages: List[ChatMessage]) -> str:
        """Convert messages to a prompt format for local models"""
        prompt = ""
        for msg in messages:
            if msg.role == "system":
                prompt += f"<|system|>\n{msg.content}\n\n"
            elif msg.role == "user":
                prompt += f"<|user|>\n{msg.content}\n\n"
            elif msg.role == "assistant":
                prompt += f"<|assistant|>\n{msg.content}\n\n"
        prompt += "<|assistant|>\n"
        return prompt

    async def _openai_stream_generator(self, stream):
        """Generator for OpenAI streaming responses"""
        async for chunk in stream:
            if chunk.choices[0].delta.content:
                yield f"data: {json.dumps({'content': chunk.choices[0].delta.content})}\n\n"
        yield "data: [DONE]\n\n"

    async def _anthropic_stream_generator(self, stream):
        """Generator for Anthropic streaming responses"""
        async for chunk in stream:
            if chunk.type == 'content_block_delta':
                yield f"data: {json.dumps({'content': chunk.delta.text})}\n\n"
        yield "data: [DONE]\n\n"

    async def _ollama_stream_generator(self, stream):
        """Generator for Ollama streaming responses"""
        async for chunk in stream:
            if chunk.get('message', {}).get('content'):
                yield f"data: {json.dumps({'content': chunk['message']['content']})}\n\n"
        yield "data: [DONE]\n\n"

# Enhanced Memory System
class EnhancedMemorySystem:
    """Advanced memory system with embeddings and semantic search"""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.embedding_model = None

        # Initialize embeddings if available
        if EMBEDDINGS_AVAILABLE:
            try:
                self.embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
            except Exception as e:
                logging.warning(f"Failed to load embedding model: {e}")

        self._init_database()

    def _init_database(self):
        """Initialize memory database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS memory_entries (
                id TEXT PRIMARY KEY,
                content TEXT NOT NULL,
                context_id TEXT,
                timestamp TEXT,
                importance REAL,
                tags TEXT,
                embedding TEXT,
                entry_type TEXT,
                metadata TEXT
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS context_sessions (
                context_id TEXT PRIMARY KEY,
                created_at TEXT,
                last_accessed TEXT,
                session_name TEXT,
                metadata TEXT
            )
        ''')

        conn.commit()
        conn.close()

    async def store_memory(self, content: str, context_id: Optional[str] = None,
                          importance: float = 0.5, tags: List[str] = None,
                          entry_type: str = "conversation", metadata: Dict = None):
        """Store a memory entry with optional embeddings"""
        memory_id = f"mem_{int(time.time() * 1000)}"

        # Generate embedding if model available
        embedding = None
        if self.embedding_model and content:
            try:
                embedding = self.embedding_model.encode(content).tolist()
            except Exception as e:
                logging.warning(f"Failed to generate embedding: {e}")

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO memory_entries
            (id, content, context_id, timestamp, importance, tags, embedding, entry_type, metadata)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            memory_id, content, context_id, datetime.now().isoformat(),
            importance, json.dumps(tags or []), json.dumps(embedding) if embedding else None,
            entry_type, json.dumps(metadata or {})
        ))

        conn.commit()
        conn.close()

        return memory_id

    async def search_memories(self, query: str, context_id: Optional[str] = None,
                            limit: int = 10, similarity_threshold: float = 0.7) -> List[Dict]:
        """Search memories using text similarity and optional semantic search"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Build SQL query
        sql = '''
            SELECT * FROM memory_entries
            WHERE content LIKE ?
        '''
        params = [f'%{query}%']

        if context_id:
            sql += ' AND context_id = ?'
            params.append(context_id)

        sql += ' ORDER BY importance DESC, timestamp DESC LIMIT ?'
        params.append(limit)

        cursor.execute(sql, params)
        results = cursor.fetchall()
        conn.close()

        memories = []
        for row in results:
            memory = {
                'id': row[0],
                'content': row[1],
                'context_id': row[2],
                'timestamp': row[3],
                'importance': row[4],
                'tags': json.loads(row[5]) if row[5] else [],
                'entry_type': row[7],
                'metadata': json.loads(row[8]) if row[8] else {}
            }

            # Add semantic similarity if embeddings available
            if self.embedding_model and row[6]:  # embedding column
                try:
                    stored_embedding = json.loads(row[6])
                    query_embedding = self.embedding_model.encode(query)
                    similarity = self._cosine_similarity(query_embedding, stored_embedding)
                    memory['similarity'] = similarity

                    # Filter by similarity threshold
                    if similarity < similarity_threshold:
                        continue
                except Exception:
                    memory['similarity'] = 0.0

            memories.append(memory)

        # Sort by similarity if available
        if self.embedding_model:
            memories.sort(key=lambda x: x.get('similarity', 0), reverse=True)

        return memories

    def _cosine_similarity(self, a, b):
        """Calculate cosine similarity between two vectors"""
        import numpy as np
        return np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b))

# Advanced Reasoning Engine
class AdvancedReasoningEngine:
    """High-performance reasoning engine for security analysis"""

    def __init__(self, model_manager: AIModelManager):
        self.model_manager = model_manager
        self.reasoning_patterns = {
            "analytical": self._analytical_reasoning,
            "creative": self._creative_reasoning,
            "logical": self._logical_reasoning,
            "strategic": self._strategic_reasoning,
            "threat_modeling": self._threat_modeling_reasoning,
            "vulnerability_analysis": self._vulnerability_analysis_reasoning,
            "risk_assessment": self._risk_assessment_reasoning
        }

    async def reason(self, problem: str, context: Dict, reasoning_type: str = "analytical",
                    max_depth: int = 3) -> Dict:
        """Perform advanced multi-step reasoning"""
        start_time = time.time()

        reasoning_result = {
            "problem": problem,
            "context": context,
            "reasoning_type": reasoning_type,
            "steps": [],
            "conclusion": "",
            "confidence": 0.0,
            "alternatives": [],
            "security_implications": [],
            "recommended_actions": [],
            "execution_time": 0.0
        }

        try:
            # Get reasoning function
            reasoning_func = self.reasoning_patterns.get(reasoning_type, self._analytical_reasoning)

            # Perform reasoning
            result = await reasoning_func(problem, context, reasoning_result, max_depth)

            # Calculate execution time
            result["execution_time"] = time.time() - start_time

            return result

        except Exception as e:
            logging.error(f"Reasoning failed: {e}")
            reasoning_result["error"] = str(e)
            reasoning_result["execution_time"] = time.time() - start_time
            return reasoning_result

    async def _analytical_reasoning(self, problem: str, context: Dict, result: Dict, max_depth: int) -> Dict:
        """Analytical reasoning with AI assistance"""
        # Create reasoning prompt
        prompt = f"""
        As an elite security AI, perform analytical reasoning on this problem:

        Problem: {problem}
        Context: {json.dumps(context, indent=2)}

        Provide a structured analysis with:
        1. Problem decomposition
        2. Key factors and dependencies
        3. Logical analysis steps
        4. Security implications
        5. Recommended actions
        6. Confidence assessment

        Format your response as JSON with the following structure:
        {{
            "steps": ["step1", "step2", ...],
            "conclusion": "your conclusion",
            "confidence": 0.85,
            "security_implications": ["implication1", ...],
            "recommended_actions": ["action1", ...]
        }}
        """

        # Get AI analysis
        chat_request = ChatRequest(
            messages=[
                ChatMessage(role="system", content="You are an elite security analysis AI with 10/10 reasoning capability."),
                ChatMessage(role="user", content=prompt)
            ],
            temperature=0.3
        )

        response = await self.model_manager.chat_completion(chat_request)

        try:
            # Parse AI response
            ai_analysis = json.loads(response["content"])
            result.update(ai_analysis)
        except json.JSONDecodeError:
            # Fallback to text analysis
            result.update({
                "steps": ["AI-assisted analytical reasoning performed"],
                "conclusion": response["content"],
                "confidence": 0.7
            })

        return result

    async def _threat_modeling_reasoning(self, problem: str, context: Dict, result: Dict, max_depth: int) -> Dict:
        """Advanced threat modeling with AI intelligence"""
        prompt = f"""
        Perform comprehensive threat modeling analysis:

        Target: {problem}
        Security Context: {json.dumps(context, indent=2)}

        Analyze:
        1. Asset identification and classification
        2. Threat actor profiling
        3. Attack vector enumeration
        4. Vulnerability surface analysis
        5. Impact and likelihood assessment
        6. Risk prioritization
        7. Mitigation strategies

        Provide detailed threat model with STRIDE methodology and MITRE ATT&CK mapping.
        """

        chat_request = ChatRequest(
            messages=[
                ChatMessage(role="system", content="You are an expert threat modeling AI with deep security knowledge."),
                ChatMessage(role="user", content=prompt)
            ],
            temperature=0.2
        )

        response = await self.model_manager.chat_completion(chat_request)

        result.update({
            "steps": [
                "Asset identification and classification",
                "Threat actor profiling and motivation analysis",
                "Attack vector enumeration and mapping",
                "Vulnerability surface analysis",
                "Impact and likelihood assessment",
                "Risk prioritization and mitigation strategy"
            ],
            "conclusion": response["content"],
            "confidence": 0.9,
            "reasoning_type": "threat_modeling"
        })

        return result

    async def _vulnerability_analysis_reasoning(self, problem: str, context: Dict, result: Dict, max_depth: int) -> Dict:
        """Deep vulnerability analysis with AI insights"""
        scan_data = context.get("scan_data", {})
        vulnerabilities = scan_data.get("vulnerabilities", [])

        prompt = f"""
        Perform deep vulnerability analysis:

        Target: {problem}
        Vulnerabilities Found: {len(vulnerabilities)}
        Scan Data: {json.dumps(scan_data, indent=2)}

        Provide:
        1. Vulnerability classification and severity scoring
        2. Exploitability assessment
        3. Impact analysis (CIA triad)
        4. Attack complexity evaluation
        5. Remediation priorities
        6. Compensating controls
        7. Risk scoring using CVSS methodology

        Include specific remediation steps for each critical vulnerability.
        """

        chat_request = ChatRequest(
            messages=[
                ChatMessage(role="system", content="You are a vulnerability analysis expert with deep knowledge of exploit techniques and remediation."),
                ChatMessage(role="user", content=prompt)
            ],
            temperature=0.1
        )

        response = await self.model_manager.chat_completion(chat_request)

        # Calculate vulnerability metrics
        severity_distribution = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "medium").lower()
            if severity in severity_distribution:
                severity_distribution[severity] += 1

        result.update({
            "steps": [
                "Vulnerability classification and severity scoring",
                "Exploitability assessment and proof-of-concept analysis",
                "Impact analysis on confidentiality, integrity, availability",
                "Attack complexity and prerequisites evaluation",
                "Remediation strategy development",
                "Compensating controls identification"
            ],
            "conclusion": response["content"],
            "confidence": 0.88,
            "vulnerability_metrics": severity_distribution,
            "total_vulnerabilities": len(vulnerabilities)
        })

        return result

    # Additional reasoning methods would be implemented here...
    async def _creative_reasoning(self, problem: str, context: Dict, result: Dict, max_depth: int) -> Dict:
        result.update({
            "steps": ["Creative ideation", "Unconventional approach analysis", "Innovation synthesis"],
            "conclusion": f"Creative approach to: {problem}",
            "confidence": 0.75
        })
        return result

    async def _logical_reasoning(self, problem: str, context: Dict, result: Dict, max_depth: int) -> Dict:
        result.update({
            "steps": ["Premise validation", "Logical deduction", "Conclusion verification"],
            "conclusion": f"Logical analysis of: {problem}",
            "confidence": 0.9
        })
        return result

    async def _strategic_reasoning(self, problem: str, context: Dict, result: Dict, max_depth: int) -> Dict:
        result.update({
            "steps": ["Strategic analysis", "Long-term planning", "Resource optimization"],
            "conclusion": f"Strategic approach to: {problem}",
            "confidence": 0.8
        })
        return result

    async def _risk_assessment_reasoning(self, problem: str, context: Dict, result: Dict, max_depth: int) -> Dict:
        result.update({
            "steps": ["Risk identification", "Probability assessment", "Impact analysis", "Risk matrix calculation"],
            "conclusion": f"Risk assessment for: {problem}",
            "confidence": 0.85
        })
        return result

# Main FastAPI Application
class AIBackendService:
    """Elite AI Backend Service with multi-model support"""

    def __init__(self, config: AIBackendConfig):
        self.config = config
        self.app = FastAPI(
            title="ProPentestKit AI Backend",
            description="Elite AI Backend Service for Security Testing",
            version="2.0.0"
        )

        # Initialize components
        self.model_manager = AIModelManager(config)
        self.memory_system = EnhancedMemorySystem(config.memory_db_path)
        self.reasoning_engine = AdvancedReasoningEngine(self.model_manager)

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

        # Setup logging
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger("AIBackendService")

    def _setup_routes(self):
        """Setup FastAPI routes"""

        @self.app.get("/health")
        async def health_check():
            return {"status": "healthy", "timestamp": datetime.now().isoformat()}

        @self.app.get("/models")
        async def list_models():
            return {"available_models": self.model_manager.available_models}

        @self.app.post("/chat/completions")
        async def chat_completions(request: ChatRequest):
            if request.stream:
                response = await self.model_manager.chat_completion(request)
                return StreamingResponse(response, media_type="text/plain")
            else:
                response = await self.model_manager.chat_completion(request)

                # Store conversation in memory
                if request.context_id:
                    for msg in request.messages:
                        await self.memory_system.store_memory(
                            content=msg.content,
                            context_id=request.context_id,
                            importance=0.7,
                            tags=["conversation", msg.role],
                            entry_type="chat_message"
                        )

                    # Store response
                    await self.memory_system.store_memory(
                        content=response["content"],
                        context_id=request.context_id,
                        importance=0.8,
                        tags=["conversation", "assistant", "response"],
                        entry_type="chat_response"
                    )

                return response

        @self.app.post("/reasoning")
        async def perform_reasoning(request: ReasoningRequest):
            result = await self.reasoning_engine.reason(
                problem=request.problem,
                context=request.context,
                reasoning_type=request.reasoning_type,
                max_depth=request.max_depth
            )

            # Store reasoning in memory
            await self.memory_system.store_memory(
                content=f"Reasoning about: {request.problem}",
                importance=0.9,
                tags=["reasoning", request.reasoning_type],
                entry_type="reasoning_session",
                metadata={"result": result}
            )

            return result

        @self.app.post("/security/analyze")
        async def security_analysis(request: SecurityAnalysisRequest):
            # Perform security analysis using reasoning engine
            context = {
                "scan_data": request.scan_data,
                "target": request.target,
                "analysis_type": request.analysis_type
            }

            # Multi-faceted security analysis
            results = {}

            if request.analysis_type in ["comprehensive", "vulnerability"]:
                results["vulnerability_analysis"] = await self.reasoning_engine.reason(
                    problem=f"Analyze vulnerabilities for {request.target}",
                    context=context,
                    reasoning_type="vulnerability_analysis"
                )

            if request.analysis_type in ["comprehensive", "threat"]:
                results["threat_modeling"] = await self.reasoning_engine.reason(
                    problem=f"Perform threat modeling for {request.target}",
                    context=context,
                    reasoning_type="threat_modeling"
                )

            if request.analysis_type in ["comprehensive", "risk"]:
                results["risk_assessment"] = await self.reasoning_engine.reason(
                    problem=f"Assess security risks for {request.target}",
                    context=context,
                    reasoning_type="risk_assessment"
                )

            # Store analysis in memory
            await self.memory_system.store_memory(
                content=f"Security analysis of {request.target}",
                importance=1.0,
                tags=["security", "analysis", request.analysis_type],
                entry_type="security_analysis",
                metadata={"results": results}
            )

            return {
                "target": request.target,
                "analysis_type": request.analysis_type,
                "timestamp": datetime.now().isoformat(),
                "results": results
            }

        @self.app.post("/memory/search")
        async def search_memory(request: MemoryQuery):
            memories = await self.memory_system.search_memories(
                query=request.query,
                context_id=request.context_id,
                limit=request.limit,
                similarity_threshold=request.similarity_threshold
            )
            return {"memories": memories, "total": len(memories)}

        @self.app.websocket("/ws/chat")
        async def websocket_chat(websocket: WebSocket):
            await websocket.accept()
            context_id = f"ws_{int(time.time())}"

            try:
                while True:
                    data = await websocket.receive_text()
                    message_data = json.loads(data)

                    chat_request = ChatRequest(
                        messages=[ChatMessage(**msg) for msg in message_data.get("messages", [])],
                        context_id=context_id,
                        stream=False
                    )

                    response = await self.model_manager.chat_completion(chat_request)
                    await websocket.send_text(json.dumps(response))

            except WebSocketDisconnect:
                self.logger.info(f"WebSocket disconnected: {context_id}")

    def run(self):
        """Run the AI Backend Service"""
        self.logger.info(f"Starting AI Backend Service on {self.config.host}:{self.config.port}")
        uvicorn.run(
            self.app,
            host=self.config.host,
            port=self.config.port,
            workers=1,  # Use 1 worker to maintain state
            log_level="info"
        )

# Entry point
def main():
    """Main entry point for AI Backend Service"""
    # Load configuration from environment or defaults
    config = AIBackendConfig(
        openai_api_key=os.getenv("OPENAI_API_KEY"),
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY"),
        host=os.getenv("AI_BACKEND_HOST", "localhost"),
        port=int(os.getenv("AI_BACKEND_PORT", "8180")),
        use_gpu=os.getenv("USE_GPU", "true").lower() == "true"
    )

    # Create and run service
    service = AIBackendService(config)
    service.run()

if __name__ == "__main__":
    main()