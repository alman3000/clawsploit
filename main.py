"""
ClaWSploit Entrypoint
"""
import logging
from config import settings
from core.orchestrator import Orchestrator
from agents.cve_monitor.agent import CVEMonitorAgent
from agents.docker_setup.agent import DockerSetupAgent
from agents.exploit_dev.agent import ExploitDevAgent
from agents.host_scanner.agent import HostScannerAgent

logger = logging.getLogger(__name__)

class ClaWSploit:
    """Hauptklasse für ClaWSploit, bündelt Agenten und Orchestrator."""

    def __init__(self):
        self.reports_dir = settings.REPORTS_DIR
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        self.orchestrator = Orchestrator(self.reports_dir)
        self.cve_monitor = CVEMonitorAgent()
        self.docker_setup = DockerSetupAgent()
        self.exploit_dev = ExploitDevAgent()
        self.host_scanner = HostScannerAgent()

        self.orchestrator.register_agent(self.docker_setup.agent_id, self.docker_setup)
        self.orchestrator.register_agent(self.exploit_dev.agent_id, self.exploit_dev)
        self.orchestrator.register_agent(self.host_scanner.agent_id, self.host_scanner)

    async def process_cve(self, cve_id: str, source: str = "api") -> str | None:
        """Validiert eine CVE und startet den Workflow."""
        validation = await self.cve_monitor.run({"cve_id": cve_id, "source": source})
        if validation.get("error"):
            logger.error(f"CVE-Validierung fehlgeschlagen: {validation}")
            return None

        return await self.orchestrator.create_cve_task(cve_id, validation["cve_data"])

    def get_task_status(self, task_id: str):
        return self.orchestrator.get_task_status(task_id)

    def list_tasks(self):
        return self.orchestrator.list_tasks()

    async def get_recent_cves(self, limit: int = 20):
        return await self.cve_monitor.get_recent_cves(limit)

    async def search_cves(self, keyword: str):
        return await self.cve_monitor.search_cve_by_keyword(keyword)

    def get_agent_status(self):
        return [agent.get_status() for agent in self.orchestrator.agents.values()]
