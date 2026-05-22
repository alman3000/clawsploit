"""
CVE Monitor Agent - überwacht CVE-Feeds und extrahiert neue Vulnerabilities
"""
import logging
import asyncio
from typing import Dict, Any, Optional
from datetime import datetime

from core.agent_base import Agent
from utils.nvd_client import NVDClient

logger = logging.getLogger(__name__)

class CVEMonitorAgent(Agent):
    """
    Überwacht CVE-Feeds und validiert neue CVE-Meldungen
    """
    
    def __init__(self):
        super().__init__("CVE Monitor Agent", "cve_monitor")
        self.nvd_client = NVDClient()
        self.processed_cves = set()
    
    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """
        Verarbeitet eine CVE-Meldung
        
        Input:
            task mit:
            - cve_id: Die CVE-ID (z.B. CVE-2024-1234)
            - source: Quelle der Meldung (optional)
            
        Output:
            - validated: bool
            - cve_data: Dict mit CVE-Details
            - severity: CRITICAL, HIGH, MEDIUM, LOW
        """
        
        cve_id = task.get("cve_id", "").upper()
        
        if not cve_id.startswith("CVE-"):
            return {
                "error": "invalid_cve_id",
                "message": f"Ungültige CVE-ID Format: {cve_id}"
            }
        
        # Prüfe auf Duplikate
        if cve_id in self.processed_cves:
            logger.warning(f"CVE {cve_id} wurde bereits verarbeitet")
            return {
                "error": "duplicate",
                "message": f"CVE {cve_id} wurde bereits verarbeitet"
            }
        
        # Hole CVE-Daten von NVD
        logger.info(f"Validiere CVE: {cve_id}")
        cve_data = self.nvd_client.search_cve_by_id(cve_id)
        
        if not cve_data:
            return {
                "error": "cve_not_found",
                "message": f"CVE {cve_id} nicht in der Datenbank gefunden"
            }
        
        self.processed_cves.add(cve_id)
        
        # Bestimme Severity
        cvss_score = cve_data.get("cvss_v3_score", 0)
        if cvss_score >= 9.0:
            severity = "CRITICAL"
        elif cvss_score >= 7.0:
            severity = "HIGH"
        elif cvss_score >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        
        logger.info(f"CVE {cve_id} validiert - Severity: {severity}")
        
        return {
            "validated": True,
            "cve_id": cve_id,
            "cve_data": cve_data,
            "severity": severity,
            "cvss_score": cvss_score,
            "affected_software": cve_data.get("affected_software", []),
            "validation_timestamp": datetime.now().isoformat()
        }
    
    async def get_recent_cves(self, limit: int = 20) -> Dict[str, Any]:
        """
        Holt die letzten CVEs
        """
        logger.info(f"Hole die letzten {limit} CVEs...")
        cves = self.nvd_client.get_recent_cves(limit=limit)
        
        return {
            "count": len(cves),
            "cves": cves
        }
    
    async def search_cve_by_keyword(self, keyword: str) -> Dict[str, Any]:
        """
        Sucht CVEs nach Keyword
        """
        logger.info(f"Suche CVEs nach Keyword: {keyword}")
        cves = self.nvd_client.search_cve_by_keyword(keyword)
        
        return {
            "keyword": keyword,
            "count": len(cves),
            "cves": cves
        }
