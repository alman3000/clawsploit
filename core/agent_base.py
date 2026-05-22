"""
Base Agent Class - alle Agenten erben von dieser Klasse
"""
import json
import logging
from abc import ABC, abstractmethod
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

class AgentStatus(str, Enum):
    IDLE = "idle"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    TIMEOUT = "timeout"

class Agent(ABC):
    """
    Basis-Agent-Klasse für alle spezialisierten Agenten
    """
    
    def __init__(self, name: str, agent_id: str):
        self.name = name
        self.agent_id = agent_id
        self.status = AgentStatus.IDLE
        self.last_execution: Optional[datetime] = None
        self.result: Optional[Dict[str, Any]] = None
        self.error_message: Optional[str] = None
        
    @abstractmethod
    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """
        Führt die Agent-Aufgabe aus
        
        Args:
            task: Dictionary mit den Task-Parametern
            
        Returns:
            Dictionary mit den Ergebnissen
        """
        pass
    
    async def run(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """
        Startet die Agent-Ausführung mit Error-Handling
        """
        self.status = AgentStatus.RUNNING
        self.last_execution = datetime.now()
        
        try:
            logger.info(f"[{self.name}] Starte Task: {task}")
            self.result = await self.execute(task)
            self.status = AgentStatus.SUCCESS
            logger.info(f"[{self.name}] Task erfolgreich abgeschlossen")
            return self.result
        except TimeoutError as e:
            self.status = AgentStatus.TIMEOUT
            self.error_message = str(e)
            logger.error(f"[{self.name}] Timeout: {e}")
            return {"error": "timeout", "message": str(e)}
        except Exception as e:
            self.status = AgentStatus.FAILED
            self.error_message = str(e)
            logger.error(f"[{self.name}] Fehler: {e}", exc_info=True)
            return {"error": "failed", "message": str(e)}
    
    def get_status(self) -> Dict[str, Any]:
        """Gibt Status des Agents zurück"""
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "status": self.status.value,
            "last_execution": self.last_execution.isoformat() if self.last_execution else None,
            "error": self.error_message
        }
