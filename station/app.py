# Pentest Station (FastAPI)
# Interactive UI to engage the AI agent, launch scans, and review results

import os
import json
from datetime import datetime
from typing import Optional, Dict, Any

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

# Local imports
import sys
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'ai_agent'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'scripts'))
from pentest_agent import PentestAgent  # type: ignore
from run_full_scan import PentestOrchestrator  # type: ignore

app = FastAPI(title="Pro Pentest Station")

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
REPORTS_DIR = os.path.join(BASE_DIR, 'reports')
TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), 'templates')
STATIC_DIR = os.path.join(os.path.dirname(__file__), 'static')

os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(TEMPLATES_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

# Global singleton agent (simple for now)
AGENT = PentestAgent("Station")


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    # List last JSON primary reports
    json_dir = os.path.join(REPORTS_DIR, 'json')
    items = []
    if os.path.isdir(json_dir):
        for name in sorted(os.listdir(json_dir), reverse=True):
            if name.endswith('_primary.json'):
                items.append(name)
    return templates.TemplateResponse("ai_dashboard.html", {"request": request, "reports": items})

@app.get("/old", response_class=HTMLResponse)
async def old_dashboard(request: Request):
    # List last JSON primary reports
    json_dir = os.path.join(REPORTS_DIR, 'json')
    items = []
    if os.path.isdir(json_dir):
        for name in sorted(os.listdir(json_dir), reverse=True):
            if name.endswith('_primary.json'):
                items.append(name)
    return templates.TemplateResponse("index.html", {"request": request, "reports": items})


@app.post("/start-scan")
async def start_scan(target: str = Form(...), intensity: str = Form("normal")):
    # Launch orchestrator; run in-process (for simplicity)
    orchestrator = PentestOrchestrator(target)
    # Run asynchronously but do not block HTTP thread entirely
    import asyncio
    async def run():
        await orchestrator.run_comprehensive_scan(enable_backup=True, scan_intensity=intensity)
    asyncio.create_task(run())
    return RedirectResponse(url="/", status_code=303)


@app.get("/report/{name}", response_class=HTMLResponse)
async def view_report(request: Request, name: str):
    json_dir = os.path.join(REPORTS_DIR, 'json')
    path = os.path.join(json_dir, name)
    if not os.path.isfile(path):
        return HTMLResponse("<h3>Report not found</h3>", status_code=404)
    with open(path, 'r', encoding='utf-8') as f:
        data = json.load(f)

    # Compute actionable & group findings by tool
    vulns = data.get('vulnerabilities', [])
    actionable = [v for v in vulns if v.get('severity') in ['CRITICAL','HIGH','MEDIUM']]
    by_tool: Dict[str, Any] = {}
    for v in vulns:
        by_tool.setdefault(v.get('tool','unknown'), []).append(v)

    return templates.TemplateResponse("report.html", {
        "request": request,
        "data": data,
        "actionable_count": len(actionable),
        "by_tool": by_tool
    })


@app.post("/agent/ask", response_class=HTMLResponse)
async def agent_ask(request: Request, prompt: str = Form(...)):
    # Load most recent primary JSON report to provide real context to the agent
    json_dir = os.path.join(REPORTS_DIR, 'json')
    latest_path = None
    if os.path.isdir(json_dir):
        primaries = [n for n in os.listdir(json_dir) if n.endswith('_primary.json')]
        primaries.sort(reverse=True)
        if primaries:
            latest_path = os.path.join(json_dir, primaries[0])
    context: Dict[str, Any] = {"station": True}
    if latest_path and os.path.isfile(latest_path):
        try:
            with open(latest_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            context.update({
                "scan_output": f"Report {data.get('scan_id')} for {data.get('target')}",
                "vulnerabilities": data.get('vulnerabilities', []),
                "target": data.get('target'),
                "scan_tools": list((data.get('results') or {}).keys()) if isinstance(data.get('results'), dict) else []
            })
        except Exception:
            pass
    answer = AGENT.reasoning_engine.reason(prompt, context, "vulnerability_analysis")
    return templates.TemplateResponse("agent.html", {"request": request, "prompt": prompt, "answer": answer, "latest": os.path.basename(latest_path) if latest_path else None})
