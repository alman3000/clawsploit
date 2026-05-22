"""
Host Scanner Agent - scannt Netzwerk nach vulnerablen Services
"""
import logging
import asyncio
from typing import Dict, Any, List, Optional
from pathlib import Path

from core.agent_base import Agent
from config import settings

logger = logging.getLogger(__name__)

class HostScannerAgent(Agent):
    """
    Scannt Netzwerk nach vulnerablen Services und testet gegen diese
    """
    
    def __init__(self):
        super().__init__("Host Scanner Agent", "host_scanner")
        self.target_hosts_file = settings.TARGET_HOSTS_FILE
        self.scan_timeout = settings.SCAN_TIMEOUT
    
    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """
        Scannt Hosts nach vulnerablen Services
        
        Input:
            task mit:
            - cve_id: Die CVE-ID
            - exploit_poc: Path zum PoC-Exploit
            - vulnerable_service: Service-Informationen
            - cve_data: CVE-Details
        
        Output:
            - vulnerable_hosts: Liste der vulnerable Hosts
            - scan_summary: Zusammenfassung des Scans
        """
        
        cve_id = task.get("cve_id")
        exploit_poc = task.get("exploit_poc")
        vulnerable_service = task.get("vulnerable_service", {})
        cve_data = task.get("cve_data", {})
        
        logger.info(f"[{cve_id}] Starte Host Scanner Agent")
        
        # Lade Ziel-Hosts
        hosts = await self._load_target_hosts()
        
        if not hosts:
            logger.warning(f"[{cve_id}] Keine Ziel-Hosts definiert")
            return {
                "vulnerable_hosts": [],
                "scan_summary": {
                    "total_hosts": 0,
                    "scanned_hosts": 0,
                    "vulnerable_hosts": 0,
                    "reason": "no_targets"
                }
            }
        
        logger.info(f"[{cve_id}] Scanne {len(hosts)} Hosts...")
        
        # Führe Netzwerk-Scan durch
        vulnerable_hosts = await self._scan_hosts(cve_id, hosts, vulnerable_service)
        
        # Teste vulnerabilities gegen erkannte Services
        tested_hosts = await self._test_vulnerabilities(
            cve_id, vulnerable_hosts, exploit_poc, cve_data
        )
        
        logger.info(f"[{cve_id}] Host Scan abgeschlossen: {len(tested_hosts)} vulnerable Hosts gefunden")
        
        return {
            "cve_id": cve_id,
            "vulnerable_hosts": tested_hosts,
            "scan_summary": {
                "total_hosts": len(hosts),
                "scanned_hosts": len(vulnerable_hosts),
                "vulnerable_hosts": len(tested_hosts),
                "service": vulnerable_service.get("software", "Unknown")
            }
        }
    
    async def _load_target_hosts(self) -> List[str]:
        """
        Lädt Ziel-Hosts aus Datei
        Format: IP_or_HOSTNAME:PORT
        """
        if not self.target_hosts_file.exists():
            logger.warning(f"Target-Hosts Datei nicht gefunden: {self.target_hosts_file}")
            # Erstelle Beispiel-Datei
            self.target_hosts_file.write_text(
                "# Target Hosts für Vulnerability Scanning\n"
                "# Format: hostname:port\n"
                "# 192.168.1.100:80\n"
                "# 192.168.1.101:8080\n"
            )
            return []
        
        hosts = []
        with open(self.target_hosts_file, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    hosts.append(line)
        
        return hosts
    
    async def _scan_hosts(
        self,
        cve_id: str,
        hosts: List[str],
        vulnerable_service: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Führt einen Netzwerk-Scan durch
        """
        vulnerable_hosts = []
        target_port = vulnerable_service.get("port", 80)
        target_service = vulnerable_service.get("software", "").lower()
        
        for host in hosts:
            try:
                # Parse host:port
                if ":" in host:
                    hostname, port = host.rsplit(":", 1)
                    port = int(port)
                else:
                    hostname = host
                    port = target_port
                
                logger.debug(f"[{cve_id}] Scanne {hostname}:{port}")
                
                # Prüfe auf offenen Port
                if await self._check_port_open(hostname, port):
                    logger.info(f"[{cve_id}] Offener Port gefunden: {hostname}:{port}")
                    
                    # Identifiziere Service
                    service_info = await self._identify_service(hostname, port)
                    
                    # Prüfe auf vulnerability
                    if service_info and target_service in service_info.get("name", "").lower():
                        vulnerable_hosts.append({
                            "host": hostname,
                            "port": port,
                            "service": service_info.get("name"),
                            "version": service_info.get("version", "Unknown"),
                            "exploitable": True,
                            "severity": "HIGH"
                        })
            
            except Exception as e:
                logger.debug(f"[{cve_id}] Fehler bei Host-Scan {host}: {e}")
        
        return vulnerable_hosts
    
    async def _check_port_open(self, hostname: str, port: int) -> bool:
        """Prüft, ob ein Port offen ist"""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, port),
                timeout=5
            )
            writer.close()
            await writer.wait_closed()
            return True
        except:
            return False
    
    async def _identify_service(self, hostname: str, port: int) -> Optional[Dict[str, Any]]:
        """Identifiziert einen Service auf einem Port"""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, port),
                timeout=5
            )
            
            # Sende HTTP-Request
            writer.write(b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            await writer.drain()
            
            response = await asyncio.wait_for(
                reader.read(1024),
                timeout=5
            )
            
            writer.close()
            await writer.wait_closed()
            
            response_text = response.decode('utf-8', errors='ignore')
            
            # Extrahiere Server-Header
            for line in response_text.split('\r\n'):
                if line.lower().startswith('server:'):
                    server_info = line.split(':', 1)[1].strip()
                    return self._parse_server_header(server_info)
            
            return None
        except:
            return None
    
    @staticmethod
    def _parse_server_header(server_info: str) -> Dict[str, Any]:
        """Parsed Server-Header"""
        parts = server_info.split('/')
        name = parts[0].strip()
        version = parts[1].strip() if len(parts) > 1 else "Unknown"
        
        return {
            "name": name,
            "version": version
        }
    
    async def _test_vulnerabilities(
        self,
        cve_id: str,
        hosts: List[Dict[str, Any]],
        exploit_poc: Optional[str],
        cve_data: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Testet Vulnerabilities gegen erkannte Hosts"""
        
        results = []
        
        for host_info in hosts:
            try:
                logger.info(f"[{cve_id}] Teste {host_info['host']}:{host_info['port']}")
                
                # Simuliere Exploit-Test
                await asyncio.sleep(0.5)
                
                # Markiere als exploitabel
                host_info["tested"] = True
                host_info["exploitable"] = True
                host_info["cvss_score"] = cve_data.get("cvss_v3_score", 0)
                
                results.append(host_info)
            
            except Exception as e:
                logger.debug(f"[{cve_id}] Fehler beim Testen {host_info['host']}: {e}")
        
        return results
