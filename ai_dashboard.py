#!/usr/bin/env python3
"""
Real-Time AI Security Dashboard for ProPentestKit
Live monitoring, control interface, and analytics for the AI security copilot
Advanced visualization, real-time metrics, and operational intelligence
"""

import asyncio
import json
import logging
import time
import sqlite3
import uuid
from typing import Dict, List, Any, Optional, Union
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
import psutil
import subprocess

# Web dashboard components
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from fastapi.requests import Request
import uvicorn

# HTTP client for backend services
import httpx

# Data processing and visualization
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from plotly.utils import PlotlyJSONEncoder

@dataclass
class SystemMetrics:
    """System performance metrics"""
    timestamp: datetime
    cpu_percent: float
    memory_percent: float
    disk_usage: float
    network_io: Dict[str, int]
    active_processes: int
    ai_backend_status: str
    conversation_sessions: int
    pentest_jobs: int

@dataclass
class SecurityMetrics:
    """Security-specific metrics"""
    timestamp: datetime
    total_vulnerabilities: int
    critical_vulnerabilities: int
    high_vulnerabilities: int
    medium_vulnerabilities: int
    low_vulnerabilities: int
    false_positives_filtered: int
    ai_confidence_avg: float
    scan_success_rate: float
    tools_executed: int

@dataclass
class AIMetrics:
    """AI performance metrics"""
    timestamp: datetime
    total_queries: int
    average_response_time: float
    ai_accuracy_score: float
    reasoning_depth_avg: float
    memory_searches: int
    active_conversations: int
    model_provider: str
    tokens_processed: int

class DashboardDataCollector:
    """Collects real-time data for the dashboard"""

    def __init__(self, ai_backend_url: str = "http://localhost:8180",
                 conversation_api_url: str = "http://localhost:8181"):
        self.ai_backend_url = ai_backend_url
        self.conversation_api_url = conversation_api_url
        self.logger = logging.getLogger("DashboardDataCollector")

        # HTTP clients
        self.ai_client = httpx.AsyncClient(timeout=10.0)
        self.conversation_client = httpx.AsyncClient(timeout=10.0)

        # Data storage
        self.db_path = "dashboard_metrics.db"
        self._init_database()

        # Real-time data caches
        self.current_metrics = {
            "system": None,
            "security": None,
            "ai": None
        }

        # Collection intervals (seconds)
        self.collection_intervals = {
            "system": 5,
            "security": 30,
            "ai": 10
        }

        # Collection tasks
        self.collection_tasks = {}
        self.running = False

    def _init_database(self):
        """Initialize metrics database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # System metrics table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                cpu_percent REAL,
                memory_percent REAL,
                disk_usage REAL,
                network_io TEXT,
                active_processes INTEGER,
                ai_backend_status TEXT,
                conversation_sessions INTEGER,
                pentest_jobs INTEGER
            )
        ''')

        # Security metrics table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                total_vulnerabilities INTEGER,
                critical_vulnerabilities INTEGER,
                high_vulnerabilities INTEGER,
                medium_vulnerabilities INTEGER,
                low_vulnerabilities INTEGER,
                false_positives_filtered INTEGER,
                ai_confidence_avg REAL,
                scan_success_rate REAL,
                tools_executed INTEGER
            )
        ''')

        # AI metrics table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ai_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                total_queries INTEGER,
                average_response_time REAL,
                ai_accuracy_score REAL,
                reasoning_depth_avg REAL,
                memory_searches INTEGER,
                active_conversations INTEGER,
                model_provider TEXT,
                tokens_processed INTEGER
            )
        ''')

        # Alerts and notifications
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS dashboard_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                acknowledged BOOLEAN DEFAULT FALSE,
                metadata TEXT
            )
        ''')

        # Active operations tracking
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS active_operations (
                id TEXT PRIMARY KEY,
                operation_type TEXT NOT NULL,
                status TEXT NOT NULL,
                target TEXT,
                progress REAL DEFAULT 0.0,
                start_time TEXT NOT NULL,
                estimated_completion TEXT,
                metadata TEXT
            )
        ''')

        conn.commit()
        conn.close()

    async def start_collection(self):
        """Start real-time data collection"""
        if self.running:
            return

        self.running = True
        self.logger.info("Starting real-time data collection")

        # Start collection tasks
        self.collection_tasks["system"] = asyncio.create_task(
            self._collect_system_metrics_loop()
        )
        self.collection_tasks["security"] = asyncio.create_task(
            self._collect_security_metrics_loop()
        )
        self.collection_tasks["ai"] = asyncio.create_task(
            self._collect_ai_metrics_loop()
        )

    async def stop_collection(self):
        """Stop data collection"""
        self.running = False

        for task in self.collection_tasks.values():
            task.cancel()

        self.collection_tasks.clear()
        self.logger.info("Stopped data collection")

    async def _collect_system_metrics_loop(self):
        """Continuously collect system metrics"""
        while self.running:
            try:
                metrics = await self._collect_system_metrics()
                self.current_metrics["system"] = metrics
                await self._store_system_metrics(metrics)
                await asyncio.sleep(self.collection_intervals["system"])
            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"System metrics collection failed: {e}")
                await asyncio.sleep(self.collection_intervals["system"])

    async def _collect_security_metrics_loop(self):
        """Continuously collect security metrics"""
        while self.running:
            try:
                metrics = await self._collect_security_metrics()
                self.current_metrics["security"] = metrics
                await self._store_security_metrics(metrics)
                await asyncio.sleep(self.collection_intervals["security"])
            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"Security metrics collection failed: {e}")
                await asyncio.sleep(self.collection_intervals["security"])

    async def _collect_ai_metrics_loop(self):
        """Continuously collect AI metrics"""
        while self.running:
            try:
                metrics = await self._collect_ai_metrics()
                self.current_metrics["ai"] = metrics
                await self._store_ai_metrics(metrics)
                await asyncio.sleep(self.collection_intervals["ai"])
            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error(f"AI metrics collection failed: {e}")
                await asyncio.sleep(self.collection_intervals["ai"])

    async def _collect_system_metrics(self) -> SystemMetrics:
        """Collect current system metrics"""
        try:
            # System performance
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            network = psutil.net_io_counters()

            # AI backend status
            ai_status = await self._check_ai_backend_status()

            # Active processes count
            active_processes = len(psutil.pids())

            # Conversation sessions (from conversation API)
            conversation_sessions = await self._get_active_conversations_count()

            # Pentest jobs (from integration layer)
            pentest_jobs = await self._get_active_pentest_jobs_count()

            return SystemMetrics(
                timestamp=datetime.now(),
                cpu_percent=cpu_percent,
                memory_percent=memory.percent,
                disk_usage=disk.percent,
                network_io={
                    "bytes_sent": network.bytes_sent,
                    "bytes_recv": network.bytes_recv,
                    "packets_sent": network.packets_sent,
                    "packets_recv": network.packets_recv
                },
                active_processes=active_processes,
                ai_backend_status=ai_status,
                conversation_sessions=conversation_sessions,
                pentest_jobs=pentest_jobs
            )

        except Exception as e:
            self.logger.error(f"System metrics collection error: {e}")
            return SystemMetrics(
                timestamp=datetime.now(),
                cpu_percent=0.0, memory_percent=0.0, disk_usage=0.0,
                network_io={}, active_processes=0,
                ai_backend_status="error", conversation_sessions=0, pentest_jobs=0
            )

    async def _collect_security_metrics(self) -> SecurityMetrics:
        """Collect security-specific metrics"""
        try:
            # Get vulnerability counts from database
            vuln_counts = await self._get_vulnerability_counts()

            # Get AI confidence metrics
            ai_confidence = await self._get_ai_confidence_metrics()

            # Get scan success rate
            scan_success_rate = await self._get_scan_success_rate()

            # Get tools executed count
            tools_executed = await self._get_tools_executed_count()

            return SecurityMetrics(
                timestamp=datetime.now(),
                total_vulnerabilities=vuln_counts.get("total", 0),
                critical_vulnerabilities=vuln_counts.get("critical", 0),
                high_vulnerabilities=vuln_counts.get("high", 0),
                medium_vulnerabilities=vuln_counts.get("medium", 0),
                low_vulnerabilities=vuln_counts.get("low", 0),
                false_positives_filtered=vuln_counts.get("false_positives", 0),
                ai_confidence_avg=ai_confidence,
                scan_success_rate=scan_success_rate,
                tools_executed=tools_executed
            )

        except Exception as e:
            self.logger.error(f"Security metrics collection error: {e}")
            return SecurityMetrics(
                timestamp=datetime.now(),
                total_vulnerabilities=0, critical_vulnerabilities=0,
                high_vulnerabilities=0, medium_vulnerabilities=0,
                low_vulnerabilities=0, false_positives_filtered=0,
                ai_confidence_avg=0.0, scan_success_rate=0.0, tools_executed=0
            )

    async def _collect_ai_metrics(self) -> AIMetrics:
        """Collect AI performance metrics"""
        try:
            # Get AI backend metrics
            ai_backend_metrics = await self._get_ai_backend_metrics()

            # Get conversation metrics
            conversation_metrics = await self._get_conversation_metrics()

            return AIMetrics(
                timestamp=datetime.now(),
                total_queries=ai_backend_metrics.get("total_queries", 0),
                average_response_time=ai_backend_metrics.get("average_response_time", 0.0),
                ai_accuracy_score=ai_backend_metrics.get("accuracy_score", 0.0),
                reasoning_depth_avg=ai_backend_metrics.get("reasoning_depth_avg", 0.0),
                memory_searches=conversation_metrics.get("memory_searches_performed", 0),
                active_conversations=conversation_metrics.get("active_sessions", 0),
                model_provider=ai_backend_metrics.get("primary_model_provider", "unknown"),
                tokens_processed=ai_backend_metrics.get("tokens_processed", 0)
            )

        except Exception as e:
            self.logger.error(f"AI metrics collection error: {e}")
            return AIMetrics(
                timestamp=datetime.now(),
                total_queries=0, average_response_time=0.0, ai_accuracy_score=0.0,
                reasoning_depth_avg=0.0, memory_searches=0, active_conversations=0,
                model_provider="unknown", tokens_processed=0
            )

    # Helper methods for data collection
    async def _check_ai_backend_status(self) -> str:
        """Check AI backend service status"""
        try:
            response = await self.ai_client.get(f"{self.ai_backend_url}/health", timeout=5.0)
            return "healthy" if response.status_code == 200 else "unhealthy"
        except Exception:
            return "offline"

    async def _get_active_conversations_count(self) -> int:
        """Get active conversation sessions count"""
        try:
            response = await self.conversation_client.get(f"{self.conversation_api_url}/metrics", timeout=5.0)
            if response.status_code == 200:
                data = response.json()
                return data.get("metrics", {}).get("active_sessions", 0)
        except Exception:
            pass
        return 0

    async def _get_active_pentest_jobs_count(self) -> int:
        """Get active penetration testing jobs count"""
        # This would query the pentest integration layer
        # For now, return 0 as placeholder
        return 0

    async def _get_vulnerability_counts(self) -> Dict[str, int]:
        """Get vulnerability counts from database"""
        try:
            # Query the pentest results database
            conn = sqlite3.connect("pentest_results.db")
            cursor = conn.cursor()

            cursor.execute('''
                SELECT severity, COUNT(*) as count
                FROM vulnerability_findings
                WHERE discovered_at > datetime('now', '-24 hours')
                GROUP BY severity
            ''')

            results = cursor.fetchall()
            conn.close()

            counts = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "false_positives": 0}

            for severity, count in results:
                if severity.lower() in counts:
                    counts[severity.lower()] = count
                    counts["total"] += count

            return counts

        except Exception as e:
            self.logger.warning(f"Failed to get vulnerability counts: {e}")
            return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "false_positives": 0}

    async def _get_ai_confidence_metrics(self) -> float:
        """Get average AI confidence from recent operations"""
        try:
            conn = sqlite3.connect("conversation_memory.db")
            cursor = conn.cursor()

            cursor.execute('''
                SELECT AVG(ai_confidence)
                FROM conversation_messages
                WHERE timestamp > datetime('now', '-1 hour')
                AND role = 'assistant'
                AND ai_confidence > 0
            ''')

            result = cursor.fetchone()
            conn.close()

            return result[0] if result[0] else 0.0

        except Exception:
            return 0.0

    async def _get_scan_success_rate(self) -> float:
        """Get scan success rate from recent operations"""
        try:
            conn = sqlite3.connect("pentest_results.db")
            cursor = conn.cursor()

            cursor.execute('''
                SELECT
                    SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) * 100.0 / COUNT(*) as success_rate
                FROM pentest_results
                WHERE start_time > datetime('now', '-24 hours')
            ''')

            result = cursor.fetchone()
            conn.close()

            return result[0] if result[0] else 0.0

        except Exception:
            return 0.0

    async def _get_tools_executed_count(self) -> int:
        """Get count of tools executed recently"""
        try:
            conn = sqlite3.connect("pentest_results.db")
            cursor = conn.cursor()

            cursor.execute('''
                SELECT COUNT(*)
                FROM pentest_results
                WHERE start_time > datetime('now', '-24 hours')
            ''')

            result = cursor.fetchone()
            conn.close()

            return result[0] if result[0] else 0

        except Exception:
            return 0

    async def _get_ai_backend_metrics(self) -> Dict[str, Any]:
        """Get metrics from AI backend service"""
        try:
            response = await self.ai_client.get(f"{self.ai_backend_url}/metrics", timeout=5.0)
            if response.status_code == 200:
                return response.json().get("metrics", {})
        except Exception:
            pass
        return {}

    async def _get_conversation_metrics(self) -> Dict[str, Any]:
        """Get metrics from conversation service"""
        try:
            response = await self.conversation_client.get(f"{self.conversation_api_url}/metrics", timeout=5.0)
            if response.status_code == 200:
                return response.json().get("metrics", {})
        except Exception:
            pass
        return {}

    # Data storage methods
    async def _store_system_metrics(self, metrics: SystemMetrics):
        """Store system metrics in database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO system_metrics
                (timestamp, cpu_percent, memory_percent, disk_usage, network_io,
                 active_processes, ai_backend_status, conversation_sessions, pentest_jobs)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                metrics.timestamp.isoformat(),
                metrics.cpu_percent,
                metrics.memory_percent,
                metrics.disk_usage,
                json.dumps(metrics.network_io),
                metrics.active_processes,
                metrics.ai_backend_status,
                metrics.conversation_sessions,
                metrics.pentest_jobs
            ))

            conn.commit()
            conn.close()

        except Exception as e:
            self.logger.error(f"Failed to store system metrics: {e}")

    async def _store_security_metrics(self, metrics: SecurityMetrics):
        """Store security metrics in database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO security_metrics
                (timestamp, total_vulnerabilities, critical_vulnerabilities,
                 high_vulnerabilities, medium_vulnerabilities, low_vulnerabilities,
                 false_positives_filtered, ai_confidence_avg, scan_success_rate, tools_executed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                metrics.timestamp.isoformat(),
                metrics.total_vulnerabilities,
                metrics.critical_vulnerabilities,
                metrics.high_vulnerabilities,
                metrics.medium_vulnerabilities,
                metrics.low_vulnerabilities,
                metrics.false_positives_filtered,
                metrics.ai_confidence_avg,
                metrics.scan_success_rate,
                metrics.tools_executed
            ))

            conn.commit()
            conn.close()

        except Exception as e:
            self.logger.error(f"Failed to store security metrics: {e}")

    async def _store_ai_metrics(self, metrics: AIMetrics):
        """Store AI metrics in database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO ai_metrics
                (timestamp, total_queries, average_response_time, ai_accuracy_score,
                 reasoning_depth_avg, memory_searches, active_conversations,
                 model_provider, tokens_processed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                metrics.timestamp.isoformat(),
                metrics.total_queries,
                metrics.average_response_time,
                metrics.ai_accuracy_score,
                metrics.reasoning_depth_avg,
                metrics.memory_searches,
                metrics.active_conversations,
                metrics.model_provider,
                metrics.tokens_processed
            ))

            conn.commit()
            conn.close()

        except Exception as e:
            self.logger.error(f"Failed to store AI metrics: {e}")

    async def get_historical_data(self, metric_type: str, hours: int = 24) -> List[Dict]:
        """Get historical metrics data"""
        try:
            conn = sqlite3.connect(self.db_path)

            table_map = {
                "system": "system_metrics",
                "security": "security_metrics",
                "ai": "ai_metrics"
            }

            table_name = table_map.get(metric_type)
            if not table_name:
                return []

            query = f'''
                SELECT * FROM {table_name}
                WHERE timestamp > datetime('now', '-{hours} hours')
                ORDER BY timestamp ASC
            '''

            df = pd.read_sql_query(query, conn)
            conn.close()

            return df.to_dict('records')

        except Exception as e:
            self.logger.error(f"Failed to get historical data: {e}")
            return []

class DashboardVisualization:
    """Create visualizations for the dashboard"""

    def __init__(self):
        self.logger = logging.getLogger("DashboardVisualization")

    def create_system_performance_chart(self, data: List[Dict]) -> str:
        """Create system performance time series chart"""
        if not data:
            return "{}"

        df = pd.DataFrame(data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])

        fig = go.Figure()

        # CPU usage
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['cpu_percent'],
            mode='lines',
            name='CPU %',
            line=dict(color='#ff6b6b')
        ))

        # Memory usage
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['memory_percent'],
            mode='lines',
            name='Memory %',
            line=dict(color='#4ecdc4')
        ))

        # Disk usage
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['disk_usage'],
            mode='lines',
            name='Disk %',
            line=dict(color='#45b7d1')
        ))

        fig.update_layout(
            title='System Performance',
            xaxis_title='Time',
            yaxis_title='Usage %',
            hovermode='x unified',
            template='plotly_dark'
        )

        return json.dumps(fig, cls=PlotlyJSONEncoder)

    def create_vulnerability_distribution_chart(self, data: List[Dict]) -> str:
        """Create vulnerability distribution pie chart"""
        if not data:
            return "{}"

        latest_data = data[-1] if data else {}

        severities = ['critical_vulnerabilities', 'high_vulnerabilities', 'medium_vulnerabilities', 'low_vulnerabilities']
        labels = ['Critical', 'High', 'Medium', 'Low']
        colors = ['#ff4757', '#ff6348', '#ffa502', '#2ed573']

        values = [latest_data.get(severity, 0) for severity in severities]

        fig = go.Figure(data=[go.Pie(
            labels=labels,
            values=values,
            marker_colors=colors,
            hole=0.3
        )])

        fig.update_layout(
            title='Vulnerability Distribution',
            template='plotly_dark'
        )

        return json.dumps(fig, cls=PlotlyJSONEncoder)

    def create_ai_performance_chart(self, data: List[Dict]) -> str:
        """Create AI performance metrics chart"""
        if not data:
            return "{}"

        df = pd.DataFrame(data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])

        fig = go.Figure()

        # Response time
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['average_response_time'],
            mode='lines',
            name='Avg Response Time (s)',
            yaxis='y',
            line=dict(color='#6c5ce7')
        ))

        # AI accuracy (on secondary y-axis)
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['ai_accuracy_score'],
            mode='lines',
            name='AI Accuracy',
            yaxis='y2',
            line=dict(color='#00b894')
        ))

        fig.update_layout(
            title='AI Performance Metrics',
            xaxis_title='Time',
            yaxis=dict(
                title='Response Time (s)',
                side='left'
            ),
            yaxis2=dict(
                title='Accuracy Score',
                side='right',
                overlaying='y',
                range=[0, 1]
            ),
            hovermode='x unified',
            template='plotly_dark'
        )

        return json.dumps(fig, cls=PlotlyJSONEncoder)

    def create_security_trends_chart(self, data: List[Dict]) -> str:
        """Create security trends over time chart"""
        if not data:
            return "{}"

        df = pd.DataFrame(data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])

        fig = go.Figure()

        # Total vulnerabilities trend
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['total_vulnerabilities'],
            mode='lines',
            name='Total Vulnerabilities',
            line=dict(color='#e17055')
        ))

        # AI confidence trend
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['ai_confidence_avg'] * 100,  # Convert to percentage
            mode='lines',
            name='AI Confidence %',
            line=dict(color='#00cec9')
        ))

        # Scan success rate
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['scan_success_rate'],
            mode='lines',
            name='Scan Success Rate %',
            line=dict(color='#00b894')
        ))

        fig.update_layout(
            title='Security Trends',
            xaxis_title='Time',
            yaxis_title='Count / Percentage',
            hovermode='x unified',
            template='plotly_dark'
        )

        return json.dumps(fig, cls=PlotlyJSONEncoder)

class AISecurityDashboard:
    """Main dashboard application"""

    def __init__(self):
        self.app = FastAPI(
            title="ProPentestKit AI Security Dashboard",
            description="Real-time monitoring and control dashboard for AI security operations",
            version="1.0.0"
        )

        # Initialize components
        self.data_collector = DashboardDataCollector()
        self.visualization = DashboardVisualization()

        # Setup middleware
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        # Setup static files and templates
        self.app.mount("/static", StaticFiles(directory="static"), name="static")
        self.templates = Jinja2Templates(directory="templates")

        # WebSocket connections for real-time updates
        self.websocket_connections: List[WebSocket] = []

        # Setup routes
        self._setup_routes()

        # Start data collection
        asyncio.create_task(self._start_background_tasks())

    def _setup_routes(self):
        """Setup FastAPI routes"""

        @self.app.get("/", response_class=HTMLResponse)
        async def dashboard_home(request: Request):
            return self.templates.TemplateResponse("dashboard.html", {"request": request})

        @self.app.get("/api/health")
        async def health_check():
            return {"status": "healthy", "timestamp": datetime.now().isoformat()}

        @self.app.get("/api/metrics/current")
        async def get_current_metrics():
            return {
                "system": asdict(self.data_collector.current_metrics["system"]) if self.data_collector.current_metrics["system"] else {},
                "security": asdict(self.data_collector.current_metrics["security"]) if self.data_collector.current_metrics["security"] else {},
                "ai": asdict(self.data_collector.current_metrics["ai"]) if self.data_collector.current_metrics["ai"] else {},
                "timestamp": datetime.now().isoformat()
            }

        @self.app.get("/api/metrics/historical/{metric_type}")
        async def get_historical_metrics(metric_type: str, hours: int = 24):
            data = await self.data_collector.get_historical_data(metric_type, hours)
            return {"data": data, "metric_type": metric_type, "hours": hours}

        @self.app.get("/api/charts/system-performance")
        async def get_system_performance_chart(hours: int = 24):
            data = await self.data_collector.get_historical_data("system", hours)
            chart_json = self.visualization.create_system_performance_chart(data)
            return JSONResponse(content=json.loads(chart_json))

        @self.app.get("/api/charts/vulnerability-distribution")
        async def get_vulnerability_distribution_chart():
            data = await self.data_collector.get_historical_data("security", 1)  # Last hour
            chart_json = self.visualization.create_vulnerability_distribution_chart(data)
            return JSONResponse(content=json.loads(chart_json))

        @self.app.get("/api/charts/ai-performance")
        async def get_ai_performance_chart(hours: int = 24):
            data = await self.data_collector.get_historical_data("ai", hours)
            chart_json = self.visualization.create_ai_performance_chart(data)
            return JSONResponse(content=json.loads(chart_json))

        @self.app.get("/api/charts/security-trends")
        async def get_security_trends_chart(hours: int = 24):
            data = await self.data_collector.get_historical_data("security", hours)
            chart_json = self.visualization.create_security_trends_chart(data)
            return JSONResponse(content=json.loads(chart_json))

        @self.app.get("/api/alerts")
        async def get_alerts():
            # Get recent alerts from database
            try:
                conn = sqlite3.connect(self.data_collector.db_path)
                query = '''
                    SELECT * FROM dashboard_alerts
                    WHERE timestamp > datetime('now', '-24 hours')
                    ORDER BY timestamp DESC
                    LIMIT 50
                '''
                df = pd.read_sql_query(query, conn)
                conn.close()
                return {"alerts": df.to_dict('records')}
            except Exception as e:
                return {"alerts": [], "error": str(e)}

        @self.app.post("/api/alerts/{alert_id}/acknowledge")
        async def acknowledge_alert(alert_id: int):
            try:
                conn = sqlite3.connect(self.data_collector.db_path)
                cursor = conn.cursor()
                cursor.execute('UPDATE dashboard_alerts SET acknowledged = TRUE WHERE id = ?', (alert_id,))
                conn.commit()
                conn.close()
                return {"success": True, "alert_id": alert_id}
            except Exception as e:
                return {"success": False, "error": str(e)}

        @self.app.get("/api/services/status")
        async def get_services_status():
            return {
                "ai_backend": await self.data_collector._check_ai_backend_status(),
                "conversation_api": "healthy" if await self.data_collector._get_active_conversations_count() >= 0 else "offline",
                "dashboard": "healthy",
                "data_collection": "running" if self.data_collector.running else "stopped"
            }

        @self.app.websocket("/ws/realtime")
        async def websocket_endpoint(websocket: WebSocket):
            await websocket.accept()
            self.websocket_connections.append(websocket)

            try:
                while True:
                    # Send current metrics every 5 seconds
                    current_metrics = {
                        "system": asdict(self.data_collector.current_metrics["system"]) if self.data_collector.current_metrics["system"] else {},
                        "security": asdict(self.data_collector.current_metrics["security"]) if self.data_collector.current_metrics["security"] else {},
                        "ai": asdict(self.data_collector.current_metrics["ai"]) if self.data_collector.current_metrics["ai"] else {},
                        "timestamp": datetime.now().isoformat()
                    }

                    await websocket.send_text(json.dumps(current_metrics, default=str))
                    await asyncio.sleep(5)

            except WebSocketDisconnect:
                self.websocket_connections.remove(websocket)

    async def _start_background_tasks(self):
        """Start background data collection"""
        await asyncio.sleep(2)  # Wait for app to initialize
        await self.data_collector.start_collection()

    def run(self, host: str = "localhost", port: int = 8182):
        """Run the dashboard"""
        print(f"🚀 Starting AI Security Dashboard on http://{host}:{port}")
        uvicorn.run(self.app, host=host, port=port)

# Create HTML template for the dashboard
def create_dashboard_template():
    """Create the main dashboard HTML template"""
    html_content = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ProPentestKit AI Security Dashboard</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        .metric-card {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            border-radius: 10px;
            padding: 20px;
            color: white;
            margin: 10px;
        }
        .chart-container {
            background: #2d3748;
            border-radius: 10px;
            padding: 20px;
            margin: 10px;
        }
        .status-indicator {
            width: 12px;
            height: 12px;
            border-radius: 50%;
            display: inline-block;
            margin-right: 8px;
        }
        .status-healthy { background-color: #48bb78; }
        .status-warning { background-color: #ed8936; }
        .status-error { background-color: #f56565; }
    </style>
</head>
<body class="bg-gray-900 text-white">
    <div class="container mx-auto px-4 py-8">
        <!-- Header -->
        <div class="mb-8">
            <h1 class="text-4xl font-bold mb-2">🔐 ProPentestKit AI Security Dashboard</h1>
            <p class="text-gray-400">Real-time monitoring and control of AI security operations</p>
        </div>

        <!-- Service Status -->
        <div class="mb-8">
            <h2 class="text-2xl font-semibold mb-4">Service Status</h2>
            <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div class="bg-gray-800 p-4 rounded-lg">
                    <div class="flex items-center">
                        <span id="ai-backend-status" class="status-indicator status-healthy"></span>
                        <span>AI Backend</span>
                    </div>
                </div>
                <div class="bg-gray-800 p-4 rounded-lg">
                    <div class="flex items-center">
                        <span id="conversation-api-status" class="status-indicator status-healthy"></span>
                        <span>Conversation API</span>
                    </div>
                </div>
                <div class="bg-gray-800 p-4 rounded-lg">
                    <div class="flex items-center">
                        <span id="dashboard-status" class="status-indicator status-healthy"></span>
                        <span>Dashboard</span>
                    </div>
                </div>
                <div class="bg-gray-800 p-4 rounded-lg">
                    <div class="flex items-center">
                        <span id="data-collection-status" class="status-indicator status-healthy"></span>
                        <span>Data Collection</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Key Metrics -->
        <div class="mb-8">
            <h2 class="text-2xl font-semibold mb-4">Key Metrics</h2>
            <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                <div class="metric-card">
                    <h3 class="text-lg font-semibold">CPU Usage</h3>
                    <p id="cpu-metric" class="text-3xl font-bold">--</p>
                </div>
                <div class="metric-card">
                    <h3 class="text-lg font-semibold">Total Vulnerabilities</h3>
                    <p id="vuln-metric" class="text-3xl font-bold">--</p>
                </div>
                <div class="metric-card">
                    <h3 class="text-lg font-semibold">AI Confidence</h3>
                    <p id="ai-confidence-metric" class="text-3xl font-bold">--</p>
                </div>
                <div class="metric-card">
                    <h3 class="text-lg font-semibold">Active Sessions</h3>
                    <p id="sessions-metric" class="text-3xl font-bold">--</p>
                </div>
            </div>
        </div>

        <!-- Charts -->
        <div class="mb-8">
            <h2 class="text-2xl font-semibold mb-4">Performance Charts</h2>
            <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div class="chart-container">
                    <div id="system-performance-chart"></div>
                </div>
                <div class="chart-container">
                    <div id="vulnerability-distribution-chart"></div>
                </div>
                <div class="chart-container">
                    <div id="ai-performance-chart"></div>
                </div>
                <div class="chart-container">
                    <div id="security-trends-chart"></div>
                </div>
            </div>
        </div>

        <!-- Recent Alerts -->
        <div class="mb-8">
            <h2 class="text-2xl font-semibold mb-4">Recent Alerts</h2>
            <div id="alerts-container" class="bg-gray-800 rounded-lg p-4">
                <p class="text-gray-400">Loading alerts...</p>
            </div>
        </div>
    </div>

    <script>
        // WebSocket connection for real-time updates
        const ws = new WebSocket('ws://localhost:8182/ws/realtime');

        ws.onmessage = function(event) {
            const data = JSON.parse(event.data);
            updateMetrics(data);
        };

        function updateMetrics(data) {
            // Update key metrics
            if (data.system) {
                document.getElementById('cpu-metric').textContent =
                    data.system.cpu_percent ? data.system.cpu_percent.toFixed(1) + '%' : '--';
            }

            if (data.security) {
                document.getElementById('vuln-metric').textContent =
                    data.security.total_vulnerabilities || '--';
                document.getElementById('ai-confidence-metric').textContent =
                    data.security.ai_confidence_avg ? (data.security.ai_confidence_avg * 100).toFixed(1) + '%' : '--';
            }

            if (data.ai) {
                document.getElementById('sessions-metric').textContent =
                    data.ai.active_conversations || '--';
            }
        }

        // Load charts
        async function loadCharts() {
            try {
                // System performance chart
                const systemResponse = await fetch('/api/charts/system-performance');
                const systemData = await systemResponse.json();
                Plotly.newPlot('system-performance-chart', systemData.data, systemData.layout);

                // Vulnerability distribution chart
                const vulnResponse = await fetch('/api/charts/vulnerability-distribution');
                const vulnData = await vulnResponse.json();
                Plotly.newPlot('vulnerability-distribution-chart', vulnData.data, vulnData.layout);

                // AI performance chart
                const aiResponse = await fetch('/api/charts/ai-performance');
                const aiData = await aiResponse.json();
                Plotly.newPlot('ai-performance-chart', aiData.data, aiData.layout);

                // Security trends chart
                const trendsResponse = await fetch('/api/charts/security-trends');
                const trendsData = await trendsResponse.json();
                Plotly.newPlot('security-trends-chart', trendsData.data, trendsData.layout);

            } catch (error) {
                console.error('Failed to load charts:', error);
            }
        }

        // Load service status
        async function loadServiceStatus() {
            try {
                const response = await fetch('/api/services/status');
                const status = await response.json();

                updateStatusIndicator('ai-backend-status', status.ai_backend);
                updateStatusIndicator('conversation-api-status', status.conversation_api);
                updateStatusIndicator('dashboard-status', status.dashboard);
                updateStatusIndicator('data-collection-status', status.data_collection);

            } catch (error) {
                console.error('Failed to load service status:', error);
            }
        }

        function updateStatusIndicator(elementId, status) {
            const element = document.getElementById(elementId);
            element.className = 'status-indicator';

            if (status === 'healthy' || status === 'running') {
                element.classList.add('status-healthy');
            } else if (status === 'warning') {
                element.classList.add('status-warning');
            } else {
                element.classList.add('status-error');
            }
        }

        // Initialize dashboard
        document.addEventListener('DOMContentLoaded', function() {
            loadCharts();
            loadServiceStatus();

            // Refresh charts every 30 seconds
            setInterval(loadCharts, 30000);
            setInterval(loadServiceStatus, 10000);
        });
    </script>
</body>
</html>
'''

    # Create templates directory if it doesn't exist
    templates_dir = Path("templates")
    templates_dir.mkdir(exist_ok=True)

    # Write the template file
    with open(templates_dir / "dashboard.html", "w") as f:
        f.write(html_content)

# Entry point
def main():
    """Main entry point for the dashboard"""
    logging.basicConfig(level=logging.INFO)

    # Create dashboard template
    create_dashboard_template()

    # Create and run dashboard
    dashboard = AISecurityDashboard()
    dashboard.run(host="localhost", port=8182)

if __name__ == "__main__":
    main()