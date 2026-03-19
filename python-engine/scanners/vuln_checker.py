import json
import os
from config import DATA_DIR


class VulnChecker:
    """matches scan results against known vulnerabilities database"""

    def __init__(self):
        vulns_file = os.path.join(DATA_DIR, 'known_vulns.json')
        with open(vulns_file, 'r') as f:
            data = json.load(f)
            self.vuln_db = data['vulnerabilities']

    def check(self, scan_results):
        """take a list of open port dicts, return any matched vulns"""
        findings = []

        for port_info in scan_results:
            service = port_info.get('service', '')
            version = port_info.get('version', '') or ''
            banner = port_info.get('banner', '') or ''

            for vuln in self.vuln_db:
                if not self._service_matches(service, vuln['service']):
                    continue

                # check if version matches
                if self._version_matches(version, banner, vuln['versions']):
                    finding = {
                        'port': port_info['port'],
                        'service': service,
                        'title': vuln['title'],
                        'description': vuln['description'],
                        'severity': vuln['severity'],
                        'cve_id': vuln.get('cve_id'),
                        'recommendation': vuln['recommendation']
                    }
                    findings.append(finding)

                    # bump the port risk level if vuln is worse
                    if self._severity_rank(vuln['severity']) > self._severity_rank(port_info.get('risk_level', 'info')):
                        port_info['risk_level'] = vuln['severity']

        return findings

    def _service_matches(self, detected_service, vuln_service):
        """check if detected service name matches the vuln entry"""
        if not detected_service:
            return False
        return detected_service.lower().startswith(vuln_service.lower()) or \
               vuln_service.lower() in detected_service.lower()

    def _version_matches(self, version, banner, vuln_versions):
        """see if the detected version matches any known bad versions"""
        # wildcard = any version of this service is risky
        if '*' in vuln_versions:
            return True

        combined = f"{version} {banner}".lower()
        for bad_ver in vuln_versions:
            if bad_ver.lower() in combined:
                return True

        return False

    def _severity_rank(self, severity):
        ranks = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
        return ranks.get(severity, 0)
