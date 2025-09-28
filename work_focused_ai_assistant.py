#!/usr/bin/env python3
"""
🤖 WORK-FOCUSED AI ASSISTANT
Enhanced AI assistant specialized for professional work environments
Integrates with security toolkit and provides intelligent automation
"""

import os
import json
import sqlite3
import requests
import asyncio
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Union
from dataclasses import dataclass, asdict
import subprocess
import hashlib
import uuid
from pathlib import Path

# Import our enhanced components
try:
    from enhanced_security_toolkit import (
        EnhancedSecurityAgent, SecurityFinding, SecurityScan,
        ProfessionalReasoningEngine, EnhancedSecurityMemory
    )
    from professional_blueprinter import ProfessionalBluePrinter, ProjectBlueprint
    from pentest_agent import PentestAgent, PentestMemorySystem
except ImportError as e:
    print(f"⚠️ Import warning: {e}")
    print("Some features may not be available. Ensure all components are in the same directory.")

@dataclass
class WorkTask:
    """Professional work task with intelligent categorization"""
    task_id: str
    title: str
    description: str
    category: str  # development, security, analysis, documentation, testing
    priority: str  # critical, high, medium, low
    status: str  # pending, in_progress, completed, blocked
    estimated_hours: float
    actual_hours: float = 0.0
    assigned_to: str = "AI Assistant"
    tools_required: List[str] = None
    deliverables: List[str] = None
    dependencies: List[str] = None
    security_considerations: List[str] = None
    compliance_requirements: List[str] = None
    created_at: datetime = None
    updated_at: datetime = None
    completed_at: Optional[datetime] = None

    def __post_init__(self):
        if self.task_id == "":
            self.task_id = str(uuid.uuid4())
        if self.created_at is None:
            self.created_at = datetime.now()
        if self.updated_at is None:
            self.updated_at = datetime.now()
        if self.tools_required is None:
            self.tools_required = []
        if self.deliverables is None:
            self.deliverables = []
        if self.dependencies is None:
            self.dependencies = []
        if self.security_considerations is None:
            self.security_considerations = []
        if self.compliance_requirements is None:
            self.compliance_requirements = []

@dataclass
class WorkProject:
    """Professional work project with comprehensive tracking"""
    project_id: str
    name: str
    description: str
    type: str  # security_assessment, development, compliance_audit, etc.
    client: str
    start_date: datetime
    end_date: datetime
    status: str  # planning, active, paused, completed, cancelled
    budget_hours: float
    spent_hours: float = 0.0
    team_members: List[str] = None
    tasks: List[WorkTask] = None
    security_requirements: List[str] = None
    compliance_frameworks: List[str] = None
    deliverables: List[str] = None
    risk_level: str = "medium"
    authorization_status: str = "pending"

    def __post_init__(self):
        if self.team_members is None:
            self.team_members = []
        if self.tasks is None:
            self.tasks = []
        if self.security_requirements is None:
            self.security_requirements = []
        if self.compliance_frameworks is None:
            self.compliance_frameworks = []
        if self.deliverables is None:
            self.deliverables = []

class IntelligentWorkflowEngine:
    """AI-powered workflow automation for professional tasks"""

    def __init__(self):
        self.task_patterns = self._load_task_patterns()
        self.automation_rules = self._load_automation_rules()
        self.skill_matrix = self._load_skill_matrix()

    def _load_task_patterns(self) -> Dict[str, Dict]:
        """Load common task patterns for intelligent categorization"""
        return {
            "security_assessment": {
                "keywords": ["pentest", "vulnerability", "security scan", "assessment", "audit"],
                "typical_tools": ["nmap", "nuclei", "burp", "wireshark", "metasploit"],
                "deliverables": ["vulnerability report", "risk assessment", "remediation plan"],
                "estimated_hours": 40,
                "security_level": "high",
                "compliance_relevant": True
            },
            "web_development": {
                "keywords": ["website", "web app", "frontend", "backend", "api"],
                "typical_tools": ["vscode", "docker", "git", "npm", "python"],
                "deliverables": ["source code", "documentation", "deployment guide"],
                "estimated_hours": 80,
                "security_level": "medium",
                "compliance_relevant": False
            },
            "security_tool_development": {
                "keywords": ["security tool", "scanner", "analyzer", "automation"],
                "typical_tools": ["python", "bash", "docker", "kubernetes"],
                "deliverables": ["tool binary", "documentation", "test suite"],
                "estimated_hours": 60,
                "security_level": "high",
                "compliance_relevant": True
            },
            "compliance_audit": {
                "keywords": ["compliance", "audit", "gdpr", "pci", "iso", "nist"],
                "typical_tools": ["compliance scanner", "documentation tools"],
                "deliverables": ["compliance report", "gap analysis", "remediation plan"],
                "estimated_hours": 30,
                "security_level": "high",
                "compliance_relevant": True
            },
            "code_review": {
                "keywords": ["code review", "static analysis", "sast", "security review"],
                "typical_tools": ["semgrep", "bandit", "sonarqube", "codeql"],
                "deliverables": ["review report", "findings summary", "recommendations"],
                "estimated_hours": 16,
                "security_level": "medium",
                "compliance_relevant": True
            }
        }

    def _load_automation_rules(self) -> Dict[str, Dict]:
        """Load automation rules for intelligent task processing"""
        return {
            "auto_categorize": {
                "enabled": True,
                "confidence_threshold": 0.8,
                "review_required": True
            },
            "auto_estimate": {
                "enabled": True,
                "buffer_percentage": 20,
                "review_required": True
            },
            "auto_assign_tools": {
                "enabled": True,
                "suggest_alternatives": True
            },
            "auto_security_review": {
                "enabled": True,
                "require_approval": True,
                "escalate_critical": True
            }
        }

    def _load_skill_matrix(self) -> Dict[str, List[str]]:
        """Load skill matrix for intelligent task assignment"""
        return {
            "security_specialist": [
                "penetration_testing", "vulnerability_assessment", "security_analysis",
                "compliance_audit", "incident_response", "security_tool_development"
            ],
            "developer": [
                "web_development", "api_development", "database_design",
                "frontend_development", "backend_development", "devops"
            ],
            "ai_assistant": [
                "task_automation", "analysis", "documentation", "code_generation",
                "security_scanning", "compliance_checking", "workflow_optimization"
            ]
        }

    def analyze_task(self, task_description: str) -> Dict[str, Any]:
        """Intelligent task analysis using pattern matching"""
        analysis = {
            "category": "general",
            "confidence": 0.0,
            "estimated_hours": 8.0,
            "tools_suggested": [],
            "security_considerations": [],
            "compliance_requirements": [],
            "automation_opportunities": []
        }

        description_lower = task_description.lower()

        # Pattern matching
        best_match = None
        best_score = 0.0

        for pattern_name, pattern_data in self.task_patterns.items():
            score = 0.0
            keyword_matches = 0

            for keyword in pattern_data["keywords"]:
                if keyword in description_lower:
                    keyword_matches += 1
                    score += 1.0

            # Calculate confidence based on keyword matches
            if keyword_matches > 0:
                confidence = keyword_matches / len(pattern_data["keywords"])
                if confidence > best_score:
                    best_score = confidence
                    best_match = pattern_name

        if best_match and best_score >= 0.3:
            pattern = self.task_patterns[best_match]
            analysis.update({
                "category": best_match,
                "confidence": best_score,
                "estimated_hours": pattern["estimated_hours"],
                "tools_suggested": pattern["typical_tools"],
                "security_level": pattern["security_level"],
                "compliance_relevant": pattern["compliance_relevant"]
            })

            # Add security considerations
            if pattern["security_level"] == "high":
                analysis["security_considerations"] = [
                    "Ensure proper authorization before testing",
                    "Follow security testing guidelines",
                    "Implement secure data handling",
                    "Document all security findings"
                ]

            # Add compliance requirements
            if pattern["compliance_relevant"]:
                analysis["compliance_requirements"] = [
                    "Document all activities for audit trail",
                    "Follow company security policies",
                    "Ensure data protection compliance"
                ]

        return analysis

    def suggest_automation(self, task: WorkTask) -> List[Dict[str, str]]:
        """Suggest automation opportunities for tasks"""
        suggestions = []

        # Check for common automation patterns
        if "scan" in task.description.lower():
            suggestions.append({
                "type": "automated_scanning",
                "description": "Set up automated security scanning pipeline",
                "tool": "nuclei",
                "benefit": "Reduce manual effort by 70%"
            })

        if "report" in task.description.lower():
            suggestions.append({
                "type": "automated_reporting",
                "description": "Generate reports automatically from scan results",
                "tool": "custom_script",
                "benefit": "Reduce report generation time by 80%"
            })

        if "code review" in task.description.lower():
            suggestions.append({
                "type": "static_analysis",
                "description": "Implement automated code security analysis",
                "tool": "semgrep",
                "benefit": "Catch 90% of common security issues automatically"
            })

        return suggestions

class WorkFocusedAI:
    """Main AI assistant for professional work environments"""

    def __init__(self, ollama_model: str = "mcjamieg/number-1:latest"):
        self.ollama_model = ollama_model
        self.ollama_url = "http://localhost:11434/api/generate"

        # Initialize components
        self.workflow_engine = IntelligentWorkflowEngine()
        self.memory_system = self._init_work_memory()

        # Initialize integrated tools
        try:
            self.security_agent = EnhancedSecurityAgent("WorkAI-Security")
            self.blueprinter = ProfessionalBluePrinter()
            self.pentest_agent = PentestAgent("WorkAI-Pentest")
        except:
            print("⚠️ Some integrated tools not available")

        # Work context
        self.current_projects = {}
        self.active_tasks = {}
        self.work_session = {
            "start_time": datetime.now(),
            "tasks_completed": 0,
            "hours_logged": 0.0
        }

        # Setup logging
        self._setup_work_logging()

        print(f"🤖 Work-Focused AI Assistant initialized")
        print(f"🔗 Integrated with security toolkit and blueprinter")

    def _init_work_memory(self) -> sqlite3.Connection:
        """Initialize work-focused memory system"""
        db_path = os.path.join(os.path.expanduser("~"), "ProPentestKit", "work_ai_memory.db")
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()

        # Work projects table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS work_projects (
                project_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                type TEXT,
                client TEXT,
                start_date TEXT,
                end_date TEXT,
                status TEXT,
                budget_hours REAL,
                spent_hours REAL,
                team_members TEXT,
                security_requirements TEXT,
                compliance_frameworks TEXT,
                risk_level TEXT,
                authorization_status TEXT
            )
        ''')

        # Work tasks table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS work_tasks (
                task_id TEXT PRIMARY KEY,
                project_id TEXT,
                title TEXT NOT NULL,
                description TEXT,
                category TEXT,
                priority TEXT,
                status TEXT,
                estimated_hours REAL,
                actual_hours REAL,
                assigned_to TEXT,
                tools_required TEXT,
                deliverables TEXT,
                dependencies TEXT,
                security_considerations TEXT,
                compliance_requirements TEXT,
                created_at TEXT,
                updated_at TEXT,
                completed_at TEXT
            )
        ''')

        # AI recommendations table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ai_recommendations (
                id TEXT PRIMARY KEY,
                task_id TEXT,
                type TEXT,
                recommendation TEXT,
                confidence REAL,
                applied BOOLEAN,
                timestamp TEXT
            )
        ''')

        conn.commit()
        return conn

    def _setup_work_logging(self):
        """Setup professional work logging"""
        log_dir = os.path.join(os.path.expanduser("~"), "ProPentestKit", "work_logs")
        os.makedirs(log_dir, exist_ok=True)

        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - WorkAI - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(
                    os.path.join(log_dir, f"work_ai_{datetime.now().strftime('%Y%m%d')}.log"),
                    encoding='utf-8'
                ),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger("WorkAI")

    async def analyze_work_request(self, request: str) -> Dict[str, Any]:
        """Intelligent analysis of work requests using AI reasoning"""

        self.logger.info(f"Analyzing work request: {request[:100]}...")

        # Use workflow engine for initial analysis
        task_analysis = self.workflow_engine.analyze_task(request)

        # Enhance with AI reasoning
        ai_prompt = f"""
        Analyze this work request and provide professional recommendations:

        Request: {request}

        Initial Analysis:
        - Category: {task_analysis['category']}
        - Confidence: {task_analysis['confidence']}
        - Estimated Hours: {task_analysis['estimated_hours']}
        - Tools: {', '.join(task_analysis['tools_suggested'])}

        Please provide:
        1. Refined task breakdown
        2. Risk assessment
        3. Security considerations
        4. Compliance requirements
        5. Success criteria
        6. Potential challenges

        Respond in JSON format with clear sections.
        """

        try:
            ai_response = await self._get_ollama_response(ai_prompt)

            # Combine analyses
            enhanced_analysis = {
                "initial_analysis": task_analysis,
                "ai_analysis": ai_response,
                "combined_recommendations": self._combine_analyses(task_analysis, ai_response),
                "automation_suggestions": self.workflow_engine.suggest_automation(
                    WorkTask(
                        task_id="temp",
                        title="Analysis Task",
                        description=request,
                        category=task_analysis['category'],
                        priority="medium",
                        status="analysis",
                        estimated_hours=task_analysis['estimated_hours']
                    )
                )
            }

            return enhanced_analysis

        except Exception as e:
            self.logger.error(f"AI analysis failed: {e}")
            return {"error": str(e), "fallback_analysis": task_analysis}

    async def create_intelligent_project(self, project_request: str, client: str = "Internal") -> Dict[str, Any]:
        """Create a new work project with intelligent setup"""

        self.logger.info(f"Creating intelligent project for: {client}")

        # Analyze project requirements
        analysis = await self.analyze_work_request(project_request)

        # Create project structure
        project = WorkProject(
            project_id=str(uuid.uuid4()),
            name=f"AI-Analyzed Project - {datetime.now().strftime('%Y%m%d')}",
            description=project_request,
            type=analysis["initial_analysis"]["category"],
            client=client,
            start_date=datetime.now(),
            end_date=datetime.now() + timedelta(days=30),  # Default 30 days
            status="planning",
            budget_hours=analysis["initial_analysis"]["estimated_hours"]
        )

        # Add intelligent task breakdown
        tasks = await self._generate_project_tasks(project, analysis)
        project.tasks = tasks

        # Store project
        self._store_project(project)

        return {
            "success": True,
            "project": asdict(project),
            "analysis": analysis,
            "next_steps": [
                "Review and approve project structure",
                "Assign team members to tasks",
                "Set up development environment",
                "Begin initial planning phase"
            ]
        }

    async def _generate_project_tasks(self, project: WorkProject, analysis: Dict[str, Any]) -> List[WorkTask]:
        """Generate intelligent task breakdown for project"""

        ai_prompt = f"""
        Generate a detailed task breakdown for this project:

        Project: {project.description}
        Type: {project.type}
        Budget: {project.budget_hours} hours
        Client: {project.client}

        Analysis: {json.dumps(analysis['initial_analysis'], indent=2)}

        Create 5-8 specific, actionable tasks with:
        - Clear titles and descriptions
        - Realistic hour estimates
        - Required tools and deliverables
        - Dependencies between tasks
        - Security considerations

        Return as JSON array of tasks.
        """

        try:
            ai_response = await self._get_ollama_response(ai_prompt)

            # Parse AI response and create WorkTask objects
            tasks = []
            # Simplified task creation for demo
            base_tasks = [
                "Initial analysis and planning",
                "Environment setup and preparation",
                "Core implementation",
                "Security review and testing",
                "Documentation and delivery"
            ]

            for i, task_title in enumerate(base_tasks):
                task = WorkTask(
                    task_id=str(uuid.uuid4()),
                    title=task_title,
                    description=f"AI-generated task: {task_title}",
                    category=project.type,
                    priority="medium" if i < 3 else "low",
                    status="pending",
                    estimated_hours=project.budget_hours / len(base_tasks),
                    tools_required=analysis["initial_analysis"]["tools_suggested"][:2],
                    security_considerations=analysis["initial_analysis"].get("security_considerations", [])
                )
                tasks.append(task)

            return tasks

        except Exception as e:
            self.logger.error(f"Task generation failed: {e}")
            return []

    async def execute_security_workflow(self, target: str, scan_type: str = "comprehensive") -> Dict[str, Any]:
        """Execute intelligent security workflow"""

        self.logger.info(f"Executing security workflow: {scan_type} on {target}")

        try:
            # Use integrated security agent
            if hasattr(self, 'security_agent'):
                # Start authorized assessment
                assessment = await self.security_agent.start_authorized_assessment(
                    target=target,
                    assessment_type=scan_type,
                    authorization="WorkAI-Automated"
                )

                # Execute professional scan
                scan_result = await self.security_agent.execute_professional_scan(
                    scan_id=assessment['scan_id'],
                    tool="nuclei",
                    scan_type="vulnerability_assessment"
                )

                # Generate compliance report
                compliance_report = self.security_agent.generate_compliance_report(
                    scan_id=assessment['scan_id'],
                    framework="OWASP"
                )

                return {
                    "success": True,
                    "assessment": assessment,
                    "scan_result": scan_result,
                    "compliance_report": compliance_report,
                    "automated_by": "WorkAI"
                }

            else:
                # Fallback to basic pentest agent
                if hasattr(self, 'pentest_agent'):
                    scan_results = await self.pentest_agent.run_full_scan(target, scan_type)
                    return {
                        "success": True,
                        "scan_results": scan_results,
                        "automated_by": "WorkAI-Fallback"
                    }

        except Exception as e:
            self.logger.error(f"Security workflow failed: {e}")
            return {"success": False, "error": str(e)}

    async def generate_professional_code(self, project_type: str, requirements: str) -> Dict[str, Any]:
        """Generate professional code using blueprinter"""

        self.logger.info(f"Generating professional code: {project_type}")

        try:
            if hasattr(self, 'blueprinter'):
                # Map project type to blueprint
                blueprint_mapping = {
                    "web_application": "secure_web_app",
                    "api": "secure_api",
                    "security_tool": "security_tool"
                }

                blueprint_name = blueprint_mapping.get(project_type, "secure_web_app")

                # Generate project
                result = self.blueprinter.generate_project(
                    blueprint_name=blueprint_name,
                    project_name=f"WorkAI-Generated-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
                    custom_config={"requirements": requirements}
                )

                return {
                    "success": True,
                    "generated_project": result,
                    "automated_by": "WorkAI-Blueprinter"
                }

        except Exception as e:
            self.logger.error(f"Code generation failed: {e}")
            return {"success": False, "error": str(e)}

    async def _get_ollama_response(self, prompt: str) -> str:
        """Get response from Ollama model"""
        try:
            response = requests.post(self.ollama_url, json={
                "model": self.ollama_model,
                "prompt": prompt,
                "stream": False
            }, timeout=60)

            if response.status_code == 200:
                return response.json().get("response", "No response")
            else:
                raise Exception(f"Ollama API error: {response.status_code}")

        except Exception as e:
            self.logger.error(f"Ollama request failed: {e}")
            return f"AI analysis unavailable: {str(e)}"

    def _combine_analyses(self, task_analysis: Dict, ai_analysis: str) -> Dict[str, Any]:
        """Combine workflow engine and AI analyses"""
        return {
            "category": task_analysis["category"],
            "confidence": task_analysis["confidence"],
            "estimated_hours": task_analysis["estimated_hours"],
            "tools": task_analysis["tools_suggested"],
            "ai_insights": ai_analysis[:500] + "..." if len(ai_analysis) > 500 else ai_analysis,
            "security_level": task_analysis.get("security_level", "medium"),
            "automation_ready": len(task_analysis["tools_suggested"]) > 0
        }

    def _store_project(self, project: WorkProject):
        """Store project in work memory"""
        conn = sqlite3.connect(self.memory_system.name)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT OR REPLACE INTO work_projects
            (project_id, name, description, type, client, start_date, end_date,
             status, budget_hours, spent_hours, team_members, security_requirements,
             compliance_frameworks, risk_level, authorization_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            project.project_id,
            project.name,
            project.description,
            project.type,
            project.client,
            project.start_date.isoformat(),
            project.end_date.isoformat(),
            project.status,
            project.budget_hours,
            project.spent_hours,
            json.dumps(project.team_members),
            json.dumps(project.security_requirements),
            json.dumps(project.compliance_frameworks),
            project.risk_level,
            project.authorization_status
        ))

        # Store tasks
        for task in project.tasks:
            cursor.execute('''
                INSERT OR REPLACE INTO work_tasks
                (task_id, project_id, title, description, category, priority, status,
                 estimated_hours, actual_hours, assigned_to, tools_required, deliverables,
                 dependencies, security_considerations, compliance_requirements,
                 created_at, updated_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                task.task_id,
                project.project_id,
                task.title,
                task.description,
                task.category,
                task.priority,
                task.status,
                task.estimated_hours,
                task.actual_hours,
                task.assigned_to,
                json.dumps(task.tools_required),
                json.dumps(task.deliverables),
                json.dumps(task.dependencies),
                json.dumps(task.security_considerations),
                json.dumps(task.compliance_requirements),
                task.created_at.isoformat(),
                task.updated_at.isoformat(),
                task.completed_at.isoformat() if task.completed_at else None
            ))

        conn.commit()
        conn.close()

    async def interactive_work_session(self):
        """Interactive work session with AI assistance"""
        print("🤖 Work-Focused AI Assistant - Interactive Session")
        print("=" * 60)
        print("Available commands:")
        print("  analyze <request> - Analyze work request")
        print("  project <description> - Create new project")
        print("  security <target> - Run security workflow")
        print("  generate <type> <requirements> - Generate code")
        print("  status - Show current work status")
        print("  help - Show this help")
        print("  quit - Exit session")
        print()

        while True:
            try:
                command = input("WorkAI> ").strip()

                if not command:
                    continue

                if command == "quit":
                    print("👋 Work session ended. Stay productive!")
                    break

                elif command == "help":
                    print("Available commands: analyze, project, security, generate, status, quit")

                elif command == "status":
                    self._show_work_status()

                elif command.startswith("analyze "):
                    request = command[8:]
                    result = await self.analyze_work_request(request)
                    print(f"📊 Analysis: {json.dumps(result, indent=2, default=str)}")

                elif command.startswith("project "):
                    description = command[8:]
                    result = await self.create_intelligent_project(description)
                    print(f"📋 Project created: {result['project']['name']}")

                elif command.startswith("security "):
                    target = command[9:]
                    result = await self.execute_security_workflow(target)
                    print(f"🛡️ Security workflow: {result}")

                elif command.startswith("generate "):
                    parts = command[9:].split(" ", 1)
                    if len(parts) == 2:
                        project_type, requirements = parts
                        result = await self.generate_professional_code(project_type, requirements)
                        print(f"🏗️ Code generation: {result}")

                else:
                    print("❓ Unknown command. Type 'help' for available commands.")

            except KeyboardInterrupt:
                print("\n👋 Session interrupted. Goodbye!")
                break
            except Exception as e:
                print(f"❌ Error: {e}")

    def _show_work_status(self):
        """Show current work session status"""
        session_duration = datetime.now() - self.work_session["start_time"]
        print(f"⏱️ Session duration: {session_duration}")
        print(f"✅ Tasks completed: {self.work_session['tasks_completed']}")
        print(f"📊 Hours logged: {self.work_session['hours_logged']}")
        print(f"📂 Active projects: {len(self.current_projects)}")

# Professional usage example
async def main():
    """Example usage of Work-Focused AI Assistant"""

    work_ai = WorkFocusedAI()

    print("🤖 Work-Focused AI Assistant Demo")
    print("=" * 40)

    # Example: Analyze a work request
    work_request = "Conduct a comprehensive security assessment of our web application including penetration testing and compliance review"

    analysis = await work_ai.analyze_work_request(work_request)
    print(f"📊 Analysis result: {analysis['initial_analysis']['category']}")

    # Example: Create an intelligent project
    project = await work_ai.create_intelligent_project(work_request, "SecureCorp")
    print(f"📋 Project created: {project['project']['name']}")

    # Start interactive session
    await work_ai.interactive_work_session()

if __name__ == "__main__":
    asyncio.run(main())