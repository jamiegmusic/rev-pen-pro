from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
import asyncio
import os
import sys
sys.path.append(os.path.join(os.getcwd(), "ai_agent"))
from pentest_agent import PentestAgent

app = FastAPI(title="ProPentestKit Studio API")

# --- WebSocket manager for dashboard ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            await connection.send_json(message)

manager = ConnectionManager()
agent = PentestAgent()

class EngagementRequest(BaseModel):
    target: str
    engagement_type: str = "external"

class ScanRequest(BaseModel):
    target: str
    scan_type: str = "comprehensive"

class ExploitRequest(BaseModel):
    vulnerability: str
    target: str

class AIAnalysisRequest(BaseModel):
    reasoning_type: str
    context: dict

@app.post("/engagement/start")
async def start_engagement(req: EngagementRequest):
    result = await agent.start_engagement(req.target, req.engagement_type)
    return result

@app.post("/scan/run")
async def run_scan(req: ScanRequest):
    result = await agent.run_full_scan(req.target, req.scan_type)
    return result

@app.post("/exploit/generate")
async def generate_exploit(req: ExploitRequest):
    result = await agent.generate_exploit(req.vulnerability, req.target)
    return result


# Engagement status with scan history and findings count
# Engagement status with scan history and findings count
@app.get("/engagement/status")
async def engagement_status():
    status = await agent.get_engagement_status()
    findings = agent.memory_system.get_scan_history(target=status.get("engagement", {}).get("target"))
    status["findings"] = findings
    return status


# --- WebSocket endpoint for real-time dashboard updates ---
@app.websocket("/ws/dashboard")
async def websocket_dashboard(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_json()
            # Example: client can request scan progress, alerts, AI status, cloud sync
            if data.get("type") == "subscribe":
                await websocket.send_json({"type": "subscribed", "message": "Dashboard subscription active."})
            elif data.get("type") == "get_status":
                # Send current scan status, findings, vulnerabilities, AI status, cloud sync
                status = await agent.get_engagement_status()
                findings = agent.memory_system.get_scan_history()
                vulns = []
                for scan in findings:
                    vulns.extend(scan.get("vulnerabilities", []))
                ai_status = agent.reasoning_engine.get_status() if hasattr(agent.reasoning_engine, "get_status") else {}
                cloud_status = {
                    "gcp_bucket": os.getenv("GCP_BUCKET", "pentest-results-bucket"),
                    "gcp_project": os.getenv("GCP_PROJECT", "precise-armor-472300-i8"),
                    "cloudsql_db": os.getenv("CLOUDSQL_DB", "pentestdb"),
                    "cloudsql_host": os.getenv("CLOUDSQL_HOST", "127.0.0.1")
                }
                await websocket.send_json({
                    "type": "status_update",
                    "status": status,
                    "findings": findings,
                    "vulnerabilities": vulns,
                    "ai_status": ai_status,
                    "cloud_status": cloud_status
                })
            # Extend with more real-time events as needed
    except WebSocketDisconnect:
        manager.disconnect(websocket)
        await websocket.close()

# List all findings (for dashboard)
@app.get("/findings")
def list_findings():
    return agent.memory_system.get_scan_history()

# List vulnerabilities (deduped, for dashboard)
@app.get("/vulnerabilities")
def list_vulnerabilities():
    findings = agent.memory_system.get_scan_history()
    vulns = []
    for scan in findings:
        vulns.extend(scan.get("vulnerabilities", []))
    # Deduplicate by description/type
    seen = set()
    deduped = []
    for v in vulns:
        key = (v.get("description"), v.get("type"))
        if key not in seen:
            deduped.append(v)
            seen.add(key)
    return deduped

# Get latest AI analysis (for dashboard)
@app.get("/ai/latest_analysis")
def latest_ai_analysis():
    findings = agent.memory_system.get_scan_history()
    if findings:
        last = findings[0]
        return last.get("analysis", {})
    return {}

# Cloud sync status endpoint
@app.get("/cloud/status")
def cloud_status():
    return {
        "gcp_bucket": os.getenv("GCP_BUCKET", "pentest-results-bucket"),
        "gcp_project": os.getenv("GCP_PROJECT", "precise-armor-472300-i8"),
        "cloudsql_db": os.getenv("CLOUDSQL_DB", "pentestdb"),
        "cloudsql_host": os.getenv("CLOUDSQL_HOST", "127.0.0.1")
    }


# --- New AI Reasoning Endpoints ---
@app.post("/ai/reasoning")
async def ai_reasoning(req: AIAnalysisRequest):
    result = agent.reasoning_engine.reason(
        problem=f"Run {req.reasoning_type} analysis",
        context=req.context,
        reasoning_type=req.reasoning_type
    )
    return result

@app.post("/ai/anomaly_detection")
async def ai_anomaly_detection(req: AIAnalysisRequest):
    result = agent.reasoning_engine.reason(
        problem="Detect anomalies in scan results",
        context=req.context,
        reasoning_type="anomaly_detection"
    )
    return result

@app.post("/ai/exploit_prediction")
async def ai_exploit_prediction(req: AIAnalysisRequest):
    result = agent.reasoning_engine.reason(
        problem="Predict exploitability of vulnerabilities",
        context=req.context,
        reasoning_type="exploit_prediction"
    )
    return result

@app.post("/ai/post_exploitation")
async def ai_post_exploitation(req: AIAnalysisRequest):
    result = agent.reasoning_engine.reason(
        problem="Post-exploitation reasoning",
        context=req.context,
        reasoning_type="post_exploitation_reasoning"
    )
    return result

@app.post("/ai/threat_scoring")
async def ai_threat_scoring(req: AIAnalysisRequest):
    result = agent.reasoning_engine.reason(
        problem="Threat scoring",
        context=req.context,
        reasoning_type="threat_scoring"
    )
    return result

@app.post("/ai/auto_remediation")
async def ai_auto_remediation(req: AIAnalysisRequest):
    result = agent.reasoning_engine.reason(
        problem="Auto-remediation suggestions",
        context=req.context,
        reasoning_type="auto_remediation_suggestions"
    )
    return result

@app.get("/findings")
def list_findings():
    # Example: get all scan history for dashboard
    return agent.memory_system.get_scan_history()

# To run: uvicorn studio_api:app --reload --port 8000
