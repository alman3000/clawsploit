"""
Reporting Module - erstellt Berichte über Scanergebnisse
"""
import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ReportGenerator:
    """Generiert HTML und JSON Reports"""
    
    def __init__(self, reports_dir: Path):
        self.reports_dir = reports_dir
        self.reports_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_vulnerability_report(
        self,
        cve_id: str,
        docker_setup: Dict[str, Any],
        exploit_dev: Dict[str, Any],
        host_scanner: Dict[str, Any]
    ) -> str:
        """
        Generiert einen Vulnerability-Report
        """
        report_data = {
            "generated_at": datetime.now().isoformat(),
            "cve_id": cve_id,
            "phases": {
                "docker_setup": docker_setup,
                "exploit_development": exploit_dev,
                "host_scanning": host_scanner
            },
            "summary": self._generate_summary(docker_setup, exploit_dev, host_scanner)
        }
        
        report_path = self.reports_dir / f"{cve_id}_report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
        
        logger.info(f"Report generiert: {report_path}")
        return str(report_path)
    
    @staticmethod
    def _generate_summary(
        docker_setup: Dict[str, Any],
        exploit_dev: Dict[str, Any],
        host_scanner: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Generiert eine Zusammenfassung"""
        return {
            "docker_status": "SUCCESS" if not docker_setup.get("error") else "FAILED",
            "exploit_development": "SUCCESS" if exploit_dev.get("success") else "FAILED",
            "vulnerable_hosts_found": len(host_scanner.get("vulnerable_hosts", [])),
            "critical_hosts": [
                h for h in host_scanner.get("vulnerable_hosts", [])
                if h.get("severity", "").upper() in ["CRITICAL", "HIGH"]
            ]
        }
    
    def generate_html_report(
        self,
        cve_id: str,
        data: Dict[str, Any],
        output_file: Path = None
    ) -> str:
        """Generiert einen HTML-Report"""
        
        if not output_file:
            output_file = self.reports_dir / f"{cve_id}_report.html"
        
        vulnerable_hosts = data.get("vulnerable_hosts", [])
        
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>CVE {cve_id} - Vulnerability Assessment Report</title>
    <meta charset="utf-8">
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background-color: #d32f2f;
            color: white;
            padding: 20px;
            border-radius: 5px;
            margin-bottom: 20px;
        }}
        .section {{
            background-color: white;
            padding: 15px;
            margin-bottom: 15px;
            border-left: 4px solid #1976d2;
            border-radius: 3px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
        }}
        th, td {{
            padding: 10px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #f2f2f2;
            font-weight: bold;
        }}
        .critical {{
            background-color: #ffebee;
            color: #c62828;
            font-weight: bold;
        }}
        .high {{
            background-color: #fff3e0;
            color: #e65100;
        }}
        .medium {{
            background-color: #f3e5f5;
            color: #6a1b9a;
        }}
        .low {{
            background-color: #e8f5e9;
            color: #2e7d32;
        }}
        .success {{
            color: #2e7d32;
            font-weight: bold;
        }}
        .failed {{
            color: #c62828;
            font-weight: bold;
        }}
        .timestamp {{
            color: #666;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>CVE {cve_id} - Vulnerability Assessment Report</h1>
        <p class="timestamp">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    
    <div class="section">
        <h2>Executive Summary</h2>
        <p><strong>Total Vulnerable Hosts Found:</strong> {len(vulnerable_hosts)}</p>
        <p><strong>Exploit Development:</strong> <span class="{'success' if data.get('exploit_working') else 'failed'}">
            {'SUCCESS' if data.get('exploit_working') else 'FAILED'}</span></p>
    </div>
    
    <div class="section">
        <h2>Vulnerable Hosts</h2>
        {"<p>No vulnerable hosts found.</p>" if not vulnerable_hosts else self._generate_hosts_table(vulnerable_hosts)}
    </div>
    
    <div class="section">
        <h2>Technical Details</h2>
        <p><strong>CVE Description:</strong></p>
        <p>{data.get('cve_data', {}).get('description', 'N/A')}</p>
        <p><strong>CVSS Score:</strong> {data.get('cve_data', {}).get('cvss_v3_score', 'N/A')}</p>
    </div>
</body>
</html>
"""
        
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html_content)
        
        logger.info(f"HTML-Report generiert: {output_file}")
        return str(output_file)
    
    @staticmethod
    def _generate_hosts_table(hosts: List[Dict[str, Any]]) -> str:
        """Generiert eine HTML-Tabelle der vulnerable Hosts"""
        table = "<table><tr><th>Host</th><th>Service</th><th>Port</th><th>Severity</th></tr>"
        
        for host in hosts:
            severity = host.get("severity", "UNKNOWN").upper()
            severity_class = severity.lower()
            table += f"""
            <tr>
                <td>{host.get('host', 'N/A')}</td>
                <td>{host.get('service', 'N/A')}</td>
                <td>{host.get('port', 'N/A')}</td>
                <td class="{severity_class}">{severity}</td>
            </tr>
            """
        
        table += "</table>"
        return table
