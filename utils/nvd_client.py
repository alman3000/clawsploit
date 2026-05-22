"""
NVD CVE API Client - Liest CVE-Daten von der National Vulnerability Database
"""
import logging
import requests
from typing import Dict, Any, Optional, List
from datetime import datetime

logger = logging.getLogger(__name__)

class NVDClient:
    """
    Client für NVD CVE API v2.0
    https://services.nvd.nist.gov/rest/json/cves/2.0
    """
    
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.session = requests.Session()
        if api_key:
            self.session.headers.update({"Authorization": f"Bearer {api_key}"})
    
    def search_cve_by_id(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """
        Sucht eine CVE nach ihrer ID (z.B. CVE-2024-1234)
        """
        try:
            url = f"{self.BASE_URL}?cveId={cve_id}"
            response = self.session.get(url, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            if data.get("vulnerabilities"):
                vuln = data["vulnerabilities"][0]["cve"]
                logger.info(f"CVE {cve_id} gefunden")
                return self._parse_vulnerability(vuln)
            else:
                logger.warning(f"CVE {cve_id} nicht gefunden")
                return None
                
        except Exception as e:
            logger.error(f"Fehler beim Abrufen von {cve_id}: {e}")
            return None
    
    def search_cve_by_keyword(self, keyword: str, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Sucht CVEs nach Keyword
        """
        try:
            url = f"{self.BASE_URL}?keywordSearch={keyword}&resultsPerPage={limit}"
            response = self.session.get(url, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            results = []
            for vuln_data in data.get("vulnerabilities", []):
                results.append(self._parse_vulnerability(vuln_data["cve"]))
            
            logger.info(f"Found {len(results)} CVEs mit Keyword: {keyword}")
            return results
            
        except Exception as e:
            logger.error(f"Fehler bei Keyword-Suche: {e}")
            return []
    
    def get_recent_cves(self, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Holt die neuesten CVEs
        """
        try:
            url = f"{self.BASE_URL}?resultsPerPage={limit}&sortBy=published&orderBy=desc"
            response = self.session.get(url, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            results = []
            for vuln_data in data.get("vulnerabilities", []):
                results.append(self._parse_vulnerability(vuln_data["cve"]))
            
            return results
            
        except Exception as e:
            logger.error(f"Fehler beim Abrufen der neuesten CVEs: {e}")
            return []
    
    @staticmethod
    def _parse_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
        """
        Parsed eine CVE aus der NVD-Response
        """
        cve_id = vuln.get("id", "")
        descriptions = vuln.get("descriptions", [])
        description = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
        
        metrics = vuln.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {})
        cvss_v2 = metrics.get("cvssMetricV2", [{}])[0].get("cvssData", {})
        
        affected_configs = vuln.get("configurations", [])
        affected_software = []
        
        for config in affected_configs:
            for node in config.get("nodes", []):
                for cpe in node.get("cpeMatch", []):
                    affected_software.append({
                        "cpe": cpe.get("criteria"),
                        "versionStartIncluding": cpe.get("versionStartIncluding"),
                        "versionEndIncluding": cpe.get("versionEndIncluding"),
                        "vulnerable": cpe.get("vulnerable", True)
                    })
        
        return {
            "cve_id": cve_id,
            "description": description,
            "published": vuln.get("published", ""),
            "modified": vuln.get("modified", ""),
            "cvss_v3_score": cvss_v3.get("baseScore", 0),
            "cvss_v3_severity": cvss_v3.get("baseSeverity", "UNKNOWN"),
            "cvss_v2_score": cvss_v2.get("baseScore", 0),
            "cvss_v2_severity": cvss_v2.get("baseSeverity", "UNKNOWN"),
            "affected_software": affected_software,
            "references": [ref.get("url") for ref in vuln.get("references", [])]
        }
