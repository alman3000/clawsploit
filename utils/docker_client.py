"""
Docker Client Wrapper - verwaltet Docker Container für vulnerable Services
"""
import logging
import json
from typing import Dict, Any, Optional, List

try:
    import docker
    from docker.errors import ImageNotFound, ContainerError
    DOCKER_AVAILABLE = True
except ImportError:
    DOCKER_AVAILABLE = False

logger = logging.getLogger(__name__)

class DockerClient:
    """
    Wrapper für Docker-Operationen
    """
    
    def __init__(self, docker_host: str = None):
        if not DOCKER_AVAILABLE:
            logger.warning("Docker SDK nicht installiert - Docker-Funktionen deaktiviert")
            self.client = None
            return
            
        try:
            if docker_host:
                self.client = docker.DockerClient(base_url=docker_host)
            else:
                self.client = docker.from_env()
            logger.info("Docker-Client initialisiert")
        except Exception as e:
            logger.error(f"Fehler beim Initialisieren des Docker-Client: {e}")
            self.client = None
    
    def create_network(self, network_name: str) -> Optional[Any]:
        """Erstellt ein Docker-Network"""
        if not self.client:
            return None
        
        try:
            network = self.client.networks.create(
                network_name,
                driver="bridge",
                check_duplicate=True
            )
            logger.info(f"Docker-Network erstellt: {network_name}")
            return network
        except Exception as e:
            logger.debug(f"Network {network_name} existiert wahrscheinlich bereits: {e}")
            try:
                return self.client.networks.get(network_name)
            except:
                return None
    
    def pull_image(self, image_name: str) -> bool:
        """Lädt ein Docker-Image herunter"""
        if not self.client:
            return False
        
        try:
            logger.info(f"Lade Docker-Image: {image_name}")
            self.client.images.pull(image_name)
            logger.info(f"Image erfolgreich geladen: {image_name}")
            return True
        except Exception as e:
            logger.error(f"Fehler beim Laden des Image: {e}")
            return False
    
    def run_container(
        self,
        image: str,
        name: str,
        ports: Dict[str, int] = None,
        environment: Dict[str, str] = None,
        network: str = None,
        volumes: Dict[str, str] = None,
        detach: bool = True
    ) -> Optional[str]:
        """
        Startet einen Docker-Container
        
        Returns:
            Container ID oder None
        """
        if not self.client:
            return None
        
        try:
            container_config = {
                "image": image,
                "name": name,
                "detach": detach,
            }
            
            if ports:
                container_config["ports"] = ports
            if environment:
                container_config["environment"] = environment
            if network:
                container_config["network"] = network
            if volumes:
                container_config["volumes"] = volumes
            
            logger.info(f"Starte Container: {name} (Image: {image})")
            container = self.client.containers.run(**container_config)
            logger.info(f"Container gestartet: {name} (ID: {container.id[:12]})")
            return container.id
            
        except Exception as e:
            logger.error(f"Fehler beim Starten des Container: {e}")
            return None
    
    def stop_container(self, container_id: str, timeout: int = 10) -> bool:
        """Stoppt einen Container"""
        if not self.client:
            return False
        
        try:
            container = self.client.containers.get(container_id)
            container.stop(timeout=timeout)
            logger.info(f"Container gestoppt: {container_id[:12]}")
            return True
        except Exception as e:
            logger.error(f"Fehler beim Stoppen des Container: {e}")
            return False
    
    def remove_container(self, container_id: str, force: bool = True) -> bool:
        """Entfernt einen Container"""
        if not self.client:
            return False
        
        try:
            container = self.client.containers.get(container_id)
            container.remove(force=force)
            logger.info(f"Container entfernt: {container_id[:12]}")
            return True
        except Exception as e:
            logger.error(f"Fehler beim Entfernen des Container: {e}")
            return False
    
    def get_container_logs(self, container_id: str) -> Optional[str]:
        """Holt die Logs eines Container"""
        if not self.client:
            return None
        
        try:
            container = self.client.containers.get(container_id)
            logs = container.logs(stdout=True, stderr=True).decode('utf-8')
            return logs
        except Exception as e:
            logger.error(f"Fehler beim Abrufen der Logs: {e}")
            return None
    
    def execute_command(self, container_id: str, command: str) -> Optional[str]:
        """Führt einen Befehl im Container aus"""
        if not self.client:
            return None
        
        try:
            container = self.client.containers.get(container_id)
            result = container.exec_run(command, stdout=True, stderr=True)
            return result.output.decode('utf-8') if result.output else None
        except Exception as e:
            logger.error(f"Fehler beim Ausführen des Befehls: {e}")
            return None
    
    def get_container_network_settings(self, container_id: str) -> Optional[Dict[str, Any]]:
        """Holt Netzwerk-Informationen eines Container"""
        if not self.client:
            return None
        
        try:
            container = self.client.containers.get(container_id)
            inspect = container.attrs
            return {
                "ip_address": inspect["NetworkSettings"]["IPAddress"],
                "ports": inspect["NetworkSettings"]["Ports"],
                "networks": inspect["NetworkSettings"]["Networks"]
            }
        except Exception as e:
            logger.error(f"Fehler beim Abrufen der Netzwerk-Einstellungen: {e}")
            return None
