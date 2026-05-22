# ClaWSploit Skill Knowledge

## OpenFang Hand Context

Diese Hand kombiniert CVE-Verarbeitung, Container-basiertes Testing und Host-Scanning in einem autonomen OpenFang Workflow.

Verwende die folgenden Mappings und Entscheidungshilfen für Observation, Exploitation und Reporting.

---

## Port → Angriffsfeld Mapping

| Port | Service | Key Checks |
|------|---------|-----------|
| 21 | FTP | Anonymous login, writable dirs, versions | 
| 22 | SSH | Version → CVE, weak algos, default creds |
| 23 | Telnet | Cleartext auth, banner version |
| 25/465/587 | SMTP | Open relay, VRFY/EXPN, CVE-2010-4344 |
| 53 | DNS | Zone transfer, recursion, AXFR |
| 80/443 | HTTP/S | Web stack, TLS, headers, hidden endpoints |
| 110/995 | POP3 | Default creds, cleartext auth |
| 139/445 | SMB | EternalBlue, anonymous shares, user enum |
| 161 | SNMP | Public/private community, MIB dump |
| 389/636 | LDAP | Anonymous bind, baseDN enum |
| 3306 | MySQL | Empty password, default creds, UDF injection |
| 3389 | RDP | BlueKeep, NLA disabled, weak crypto |
| 5432 | PostgreSQL | Default creds, COPY TO/FROM |
| 8080/8443 | Alt HTTP | Admin panels, dev consoles |

---

## CVE-Klassifikation

- Critical: Unauthenticated RCE, auth bypass, data exfiltration
- High: Auth-required RCE, significant info disclosure, privilege escalation
- Medium: Chaining erforderlich, partial exposure, configuration weakness
- Low: Defense-in-depth issues, missing hardening
- Info: Open services, version disclosure, non-exploitable metadata

Nutze diese Klassifikation beim Priorisieren von Findings.

---

## Verwundbare Dienstarchitektur

- `cve_monitor` entscheidet, ob ein CVE für ein bekanntes Dienstprofil relevant ist.
- `docker_setup` startet Container für Apache, Nginx, OpenSSH, Tomcat, MySQL, PostgreSQL, Redis und andere typische Ziel-Stacks.
- `exploit_dev` generiert PoC-Code basierend auf CVE-Klasse und Templates.
- `host_scanner` scannt den Zielhost, identifiziert Services und validiert Exploit-Potenzial.

---

## Häufige Default Credentials

| Service | Username | Password |
|---------|----------|----------|
| MySQL | root | (leer) |
| PostgreSQL | postgres | postgres |
| Redis | (none) | (none) |
| MongoDB | (none) | (none) |
| Tomcat | tomcat | tomcat / s3cret |
| Jenkins | admin | admin |
| WordPress | admin | admin |

---

## HTTP/S Prüf-Checkliste

1. TLS-Sicherheit: schwache Cipher, veraltete Protokolle, Zertifikate
2. Header-Härtung: HSTS, CSP, X-Frame-Options, X-Content-Type-Options
3. Authentifizierung: Default-Logins, Formularschwächen, brute-force
4. Injection: SQLi, XSS, CMDi, SSTI
5. Dateiexposition: robots.txt, .git, .env, Backup-Dateien
6. API-Endpunkte: /api-docs, /swagger.json, /openapi.json
7. WAF-Erkennung: wafw00f, bypass-Potential

---

## Reporting-Richtlinien

- Beschreibe jeden Fund mit Service, Port, CVE/Schwachstellenklasse, Werkzeugeinsatz und Evidenz.
- Priorisiere Findings nach Critical → High → Medium → Low → Info.
- Gib klare Empfehlungen zur Behebung:
  - Patchen/Update
  - Konfiguration korrigieren
  - Zugriff beschränken
  - Dienste abschotten

---

## OpenFang-spezifische Hinweise

- `openfang hand activate clawsploit` aktiviert die Hand.
- `openfang hand run clawsploit --target example.com --mode active` startet den Scan.
- Benutze die `docker`- und `http`-Tools in der `clawsploit`-Containerumgebung, um unbeabsichtigte Seiteneffekte zu kontrollieren.
- Achte auf die im Manifest definierten Limits und auf autorisierte Testziele.
