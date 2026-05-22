"""
Orchestrator - koordiniert alle Agenten und den Workflow
"""
import asyncio
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

class TaskStatus(str):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"

class Task:
    """Repräsentiert eine Aufgabe im System"""
    
    def __init__(self, task_id: str, task_type: str, data: Dict[str, Any]):
        self.task_id = task_id
        self.task_type = task_type
        self.data = data
        self.status = TaskStatus.PENDING
        self.created_at = datetime.now()
        self.completed_at: Optional[datetime] = None
        self.results: Dict[str, Any] = {}
        self.agent_results: List[Dict[str, Any]] = []
        
    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "task_type": self.task_type,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "data": self.data,
            "results": self.results,
            "agent_results": self.agent_results
        }

class Orchestrator:
    """
    Orchestriert Agenten und deren Workflows
    """
    
    def __init__(self, reports_dir: Path):
        self.reports_dir = reports_dir
        self.tasks: Dict[str, Task] = {}
        self.agents: Dict[str, Any] = {}
        
    def register_agent(self, agent_id: str, agent) -> None:
        """Registriert einen Agent"""
        self.agents[agent_id] = agent
        logger.info(f"Agent registriert: {agent_id}")
        
    async def create_cve_task(self, cve_id: str, cve_data: Dict[str, Any]) -> str:
        """
        Erstellt eine CVE-Task die durch alle Agenten geht
        
        Workflow:
        1. CVE Monitor - Validiert CVE
        2. Docker Setup - Startet vulnerable Version
        3. Exploit Dev - Entwickelt POC
        4. Host Scanner - Testet gegen Hosts
        """
        task_id = f"cve-{cve_id}-{datetime.now().timestamp()}"
        task = Task(task_id, "cve_exploitation", {
            "cve_id": cve_id,
            "cve_data": cve_data
        })
        
        self.tasks[task_id] = task
        logger.info(f"CVE-Task erstellt: {task_id}")
        
        # Starte asynchronen Workflow
        asyncio.create_task(self._execute_cve_workflow(task))
        return task_id
    
    async def _execute_cve_workflow(self, task: Task) -> None:
        """
        Führt den kompletten CVE-Exploitation-Workflow aus
        """
        try:
            task.status = TaskStatus.IN_PROGRESS
            
            # Phase 1: Docker Setup Agent
            if "docker_setup" in self.agents:
                logger.info(f"[{task.task_id}] Starte Docker Setup Agent")
                docker_result = await self.agents["docker_setup"].run({
                    "cve_id": task.data["cve_id"],
                    "cve_data": task.data["cve_data"]
                })
                task.agent_results.append({
                    "agent": "docker_setup",
                    "result": docker_result
                })
                
                if docker_result.get("error"):
                    logger.error(f"Docker Setup fehlgeschlagen: {docker_result}")
                    task.status = TaskStatus.FAILED
                    task.results["error"] = "Docker Setup failed"
                    return
                
                # Speichere Docker-Info für nächste Agenten
                task.data["docker_container"] = docker_result.get("container_id")
                task.data["docker_service"] = docker_result.get("service_info")
            
            # Phase 2: Exploit Development Agent
            if "exploit_dev" in self.agents:
                logger.info(f"[{task.task_id}] Starte Exploit Development Agent")
                exploit_result = await self.agents["exploit_dev"].run({
                    "cve_id": task.data["cve_id"],
                    "cve_data": task.data["cve_data"],
                    "docker_service": task.data.get("docker_service"),
                    "container_id": task.data.get("docker_container")
                })
                task.agent_results.append({
                    "agent": "exploit_dev",
                    "result": exploit_result
                })
                
                if exploit_result.get("error"):
                    logger.warning(f"Exploit Dev nicht erfolgreich: {exploit_result}")
                    task.status = TaskStatus.FAILED
                    task.results["exploit_success"] = False
                    return
                
                task.data["exploit_poc"] = exploit_result.get("poc_code")
                task.data["exploit_working"] = exploit_result.get("success", False)
            
            # Phase 3: Host Scanner Agent
            if "host_scanner" in self.agents and task.data.get("exploit_working"):
                logger.info(f"[{task.task_id}] Starte Host Scanner Agent")
                scanner_result = await self.agents["host_scanner"].run({
                    "cve_id": task.data["cve_id"],
                    "exploit_poc": task.data.get("exploit_poc"),
                    "vulnerable_service": task.data.get("docker_service"),
                    "cve_data": task.data["cve_data"]
                })
                task.agent_results.append({
                    "agent": "host_scanner",
                    "result": scanner_result
                })
                
                task.data["vulnerable_hosts"] = scanner_result.get("vulnerable_hosts", [])
            
            task.status = TaskStatus.COMPLETED
            task.completed_at = datetime.now()
            
            # Speichere Report
            await self._save_task_report(task)
            logger.info(f"CVE-Workflow abgeschlossen: {task.task_id}")
            
        except Exception as e:
            task.status = TaskStatus.FAILED
            task.results["error"] = str(e)
            logger.error(f"Fehler in CVE-Workflow: {e}", exc_info=True)
    
    async def _save_task_report(self, task: Task) -> None:
        """Speichert den Task-Report als JSON"""
        report_path = self.reports_dir / f"{task.task_id}.json"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(task.to_dict(), f, indent=2, ensure_ascii=False, default=str)
        
        logger.info(f"Report gespeichert: {report_path}")
    
    def get_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Gibt Status einer Task zurück"""
        task = self.tasks.get(task_id)
        return task.to_dict() if task else None
    
    def list_tasks(self) -> List[Dict[str, Any]]:
        """Listet alle Tasks auf"""
        return [task.to_dict() for task in self.tasks.values()]
