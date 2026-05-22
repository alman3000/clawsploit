"""
REST API für ClaWSploit
"""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Optional
import asyncio
import json
from pathlib import Path

from main import ClaWSploit
from config import settings

app = FastAPI(
    title="ClaWSploit API",
    description="Automated Vulnerability Exploitation System API",
    version="1.0.0"
)

clawsploit = ClaWSploit()

# Datenmodelle
class CVERequest(BaseModel):
    cve_id: str
    source: str = "api"

class TaskStatus(BaseModel):
    task_id: str
    status: str
    created_at: str
    completed_at: Optional[str] = None

class CVEResponse(BaseModel):
    cve_id: str
    description: str
    cvss_score: float
    severity: str

@app.get("/")
async def root():
    """Root Endpoint"""
    return {
        "name": "ClaWSploit",
        "version": "1.0.0",
        "status": "ready",
        "documentation": "/docs"
    }

@app.post("/api/v1/cve/process")
async def process_cve(request: CVERequest):
    """
    Verarbeitet eine CVE durch alle Agenten
    """
    task_id = await clawsploit.process_cve(request.cve_id, request.source)
    
    if not task_id:
        raise HTTPException(status_code=400, detail="CVE-Verarbeitung fehlgeschlagen")
    
    return {
        "task_id": task_id,
        "cve_id": request.cve_id,
        "status": "in_progress"
    }

@app.get("/api/v1/task/{task_id}")
async def get_task_status(task_id: str):
    """
    Holt Status einer Task
    """
    status = clawsploit.get_task_status(task_id)
    
    if not status:
        raise HTTPException(status_code=404, detail="Task nicht gefunden")
    
    return status

@app.get("/api/v1/tasks")
async def list_tasks():
    """
    Listet alle Tasks auf
    """
    tasks = clawsploit.list_tasks()
    return {"total": len(tasks), "tasks": tasks}

@app.get("/api/v1/cve/recent")
async def get_recent_cves(limit: int = 20):
    """
    Holt die letzten CVEs
    """
    result = await clawsploit.get_recent_cves(limit)
    return result

@app.get("/api/v1/cve/search")
async def search_cves(keyword: str):
    """
    Sucht CVEs nach Keyword
    """
    result = await clawsploit.search_cves(keyword)
    return result

@app.get("/api/v1/agents/status")
async def get_agents_status():
    """
    Holt Status aller Agenten
    """
    status = clawsploit.get_agent_status()
    return {"agents": status}

@app.get("/api/v1/reports/{cve_id}")
async def get_report(cve_id: str):
    """
    Holt den Report einer CVE
    """
    report_path = settings.REPORTS_DIR / f"cve-{cve_id}*.json"
    
    # Find the latest report
    import glob
    reports = list(glob.glob(str(report_path)))
    
    if not reports:
        raise HTTPException(status_code=404, detail="Report nicht gefunden")
    
    latest_report = max(reports, key=Path.stat)
    
    with open(latest_report, "r", encoding="utf-8") as f:
        return json.load(f)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
