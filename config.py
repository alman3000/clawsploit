"""
ClaWSploit Configuration
"""
import os
from pathlib import Path
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # Project paths
    PROJECT_ROOT: Path = Path(__file__).parent
    EXPLOITS_DIR: Path = PROJECT_ROOT / "exploits"
    REPORTS_DIR: Path = PROJECT_ROOT / "reports"
    
    # CVE Sources
    NVD_API_KEY: str = os.getenv("NVD_API_KEY", "")
    CVE_FEED_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    # Docker
    DOCKER_HOST: str = os.getenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    DOCKER_REGISTRY: str = os.getenv("DOCKER_REGISTRY", "docker.io")
    DOCKER_NETWORK: str = os.getenv("DOCKER_NETWORK", "clawsploit-network")
    
    # Host Scanning
    TARGET_HOSTS_FILE: Path = Path(os.getenv("TARGET_HOSTS_FILE", str(PROJECT_ROOT / "targets.txt")))
    SCAN_TIMEOUT: int = int(os.getenv("SCAN_TIMEOUT", "300"))
    NMAP_ARGS: str = os.getenv("NMAP_ARGS", "-sV --script vuln")
    
    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    LOG_DIR: Path = Path(os.getenv("LOG_DIR", str(PROJECT_ROOT / "logs")))
    
    # Agent Settings
    AGENT_TIMEOUT: int = int(os.getenv("AGENT_TIMEOUT", "3600"))  # 1 hour
    MAX_CONCURRENT_EXPLOITS: int = int(os.getenv("MAX_CONCURRENT_EXPLOITS", "5"))
    
    # Exploit Development
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    USE_AI_FOR_EXPLOIT_GENERATION: bool = bool(OPENAI_API_KEY)
    
    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
