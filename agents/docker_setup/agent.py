"""
Docker Setup Agent - startet vulnerable Versionen von Services in Docker
"""
import logging
import asyncio
from typing import Dict, Any, Optional
import re

from core.agent_base import Agent
from utils.docker_client import DockerClient
from config import settings

logger = logging.getLogger(__name__)

class DockerSetupAgent(Agent):
    """
    Startet vulnerable Software-Versionen in Docker-Containern
    """
    
    # Mapping von Software zu Docker-Images
    IMAGE_MAPPING = {
        "Apache": {
            "image_base": "httpd",
            "port": 80,
            "vulnerable_versions": {
                "2.4.49": "httpd:2.4.49",
                "2.4.50": "httpd:2.4.50",
                "2.4.51": "httpd:2.4.51",
            }
        },
        "Nginx": {
            "image_base": "nginx",
            "port": 80,
            "vulnerable_versions": {
                "1.16.0": "nginx:1.16.0",
                "1.17.0": "nginx:1.17.0",
                "1.18.0": "nginx:1.18.0",
            }
        },
        "OpenSSH": {
            "image_base": "openssh-server",
            "port": 22,
            "vulnerable_versions": {
                "7.4": "delfer/openssh-server:7.4",
                "8.0": "delfer/openssh-server:8.0",
            }
        },
        "Tomcat": {
            "image_base": "tomcat",
            "port": 8080,
            "vulnerable_versions": {
                "8.5.49": "tomcat:8.5.49",
                "9.0.30": "tomcat:9.0.30",
                "10.0.0": "tomcat:10.0.0",
            }
        },
        "MySQL": {
            "image_base": "mysql",
            "port": 3306,
            "vulnerable_versions": {
                "5.7.0": "mysql:5.7.0",
                "8.0.0": "mysql:8.0.0",
            }
        },
        "PostgreSQL": {
            "image_base": "postgres",
            "port": 5432,
            "vulnerable_versions": {
                "11.0": "postgres:11.0",
                "12.0": "postgres:12.0",
                "13.0": "postgres:13.0",
            }
        }
    }
    
    def __init__(self):
        super().__init__("Docker Setup Agent", "docker_setup")
        self.docker_client = DockerClient(settings.DOCKER_HOST)
        self.containers = {}
    
    async def execute(self, task: Dict[str, Any]) -> Dict[str, Any]:
        """
        Startet einen Container mit einer vulnerable Software-Version
        
        Input:
            task mit:
            - cve_id: Die CVE-ID
            - cve_data: CVE-Details
            
        Output:
            - container_id: Docker Container ID
            - service_info: Details des Services
            - port: Erreichbarer Port
        """
        
        cve_id = task.get("cve_id")
        cve_data = task.get("cve_data", {})
        
        logger.info(f"[{cve_id}] Starte Docker Setup Agent")
        
        # Extrahiere betroffene Software aus CVE
        software_info = self._extract_software_from_cve(cve_data)
        
        if not software_info:
            return {
                "error": "no_mapping",
                "message": "Keine unterstützte Software in dieser CVE gefunden"
            }
        
        software_name, version = software_info
        logger.info(f"[{cve_id}] Erkannte Software: {software_name} {version}")
        
        # Hole Image-Info
        image_info = self.IMAGE_MAPPING.get(software_name)
        if not image_info:
            return {
                "error": "software_not_supported",
                "message": f"Software {software_name} wird nicht unterstützt"
            }
        
        # Hole Docker-Image
        docker_image = image_info["vulnerable_versions"].get(version)
        if not docker_image:
            # Fallback auf base image mit version tag
            docker_image = f"{image_info['image_base']}:{version}"
        
        logger.info(f"[{cve_id}] Verwende Docker-Image: {docker_image}")
        
        # Ziehe Image herunter
        if not self.docker_client.pull_image(docker_image):
            return {
                "error": "image_pull_failed",
                "message": f"Konnte Image {docker_image} nicht laden"
            }
        
        # Erstelle Network
        self.docker_client.create_network(settings.DOCKER_NETWORK)
        
        # Starte Container
        container_name = f"clawsploit-{cve_id}-{software_name.lower()}"
        port_mapping = {f"{image_info['port']}/tcp": image_info['port']}
        
        container_id = self.docker_client.run_container(
            image=docker_image,
            name=container_name,
            ports=port_mapping,
            network=settings.DOCKER_NETWORK,
            environment={
                "LANG": "C.UTF-8",
                "CVE_TARGET": cve_id
            }
        )
        
        if not container_id:
            return {
                "error": "container_start_failed",
                "message": f"Konnte Container nicht starten"
            }
        
        # Warte kurz bis Service gestartet ist
        await asyncio.sleep(3)
        
        # Hole Netzwerk-Informationen
        network_info = self.docker_client.get_container_network_settings(container_id)
        
        self.containers[cve_id] = {
            "container_id": container_id,
            "software": software_name,
            "version": version,
            "image": docker_image
        }
        
        logger.info(f"[{cve_id}] Container erfolgreich gestartet: {container_id[:12]}")
        
        return {
            "success": True,
            "container_id": container_id,
            "container_name": container_name,
            "service_info": {
                "software": software_name,
                "version": version,
                "port": image_info['port']
            },
            "network_info": network_info,
            "cve_id": cve_id
        }
    
    def _extract_software_from_cve(self, cve_data: Dict[str, Any]) -> Optional[tuple]:
        """
        Extrahiert Softwarename und Version aus CVE-Daten
        """
        affected_software = cve_data.get("affected_software", [])
        
        if not affected_software:
            return None
        
        # Parse erstes betroffenes Softwareprodukt
        for software in affected_software:
            cpe = software.get("cpe", "")
            
            # CPE Format: cpe:2.3:a:vendor:product:version:...
            cpe_parts = cpe.split(":")
            
            if len(cpe_parts) >= 5:
                vendor = cpe_parts[3]
                product = cpe_parts[4]
                version = cpe_parts[5] if len(cpe_parts) > 5 else "latest"
                
                # Normalisiere Namen
                software_name = self._normalize_software_name(vendor, product)
                if software_name:
                    return (software_name, version)
        
        return None
    
    @staticmethod
    def _normalize_software_name(vendor: str, product: str) -> Optional[str]:
        """Normalisiert Softwarenamen"""
        product_lower = product.lower()
        
        if any(x in product_lower for x in ["apache", "httpd"]):
            return "Apache"
        elif "nginx" in product_lower:
            return "Nginx"
        elif any(x in product_lower for x in ["openssh", "ssh"]):
            return "OpenSSH"
        elif "tomcat" in product_lower:
            return "Tomcat"
        elif "mysql" in product_lower:
            return "MySQL"
        elif "postgres" in product_lower:
            return "PostgreSQL"
        
        return None
    
    async def stop_container(self, cve_id: str) -> bool:
        """Stoppt und entfernt einen Container"""
        container_info = self.containers.get(cve_id)
        if not container_info:
            return False
        
        container_id = container_info["container_id"]
        return self.docker_client.remove_container(container_id, force=True)
