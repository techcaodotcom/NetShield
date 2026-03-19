from .db_connection import get_connection
from datetime import datetime


class ScanQueries:

    @staticmethod
    def create_scan(target, scan_type='port_scan', port_range='1-1024'):
        conn = get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO scans (target, scan_type, port_range, status, started_at) VALUES (%s, %s, %s, 'running', %s)",
            (target, scan_type, port_range, datetime.now())
        )
        return cursor.lastrowid

    @staticmethod
    def update_scan_status(scan_id, status, total_scanned=0, open_found=0):
        conn = get_connection()
        if not conn:
            return
        cursor = conn.cursor()
        completed = datetime.now() if status in ('completed', 'failed') else None
        cursor.execute(
            "UPDATE scans SET status=%s, total_ports_scanned=%s, open_ports_found=%s, completed_at=%s WHERE scan_id=%s",
            (status, total_scanned, open_found, completed, scan_id)
        )

    @staticmethod
    def save_result(scan_id, port_data):
        conn = get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO scan_results (scan_id, port, protocol, state, service, version, banner, risk_level)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (scan_id, port_data['port'], port_data.get('protocol', 'TCP'),
             port_data.get('state', 'open'), port_data.get('service'),
             port_data.get('version'), port_data.get('banner'),
             port_data.get('risk_level', 'info'))
        )
        return cursor.lastrowid

    @staticmethod
    def save_vulnerability(result_id, scan_id, vuln):
        conn = get_connection()
        if not conn:
            return
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO vulnerabilities (result_id, scan_id, title, description, severity, cve_id, recommendation)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (result_id, scan_id, vuln['title'], vuln['description'],
             vuln['severity'], vuln.get('cve_id'), vuln['recommendation'])
        )

    @staticmethod
    def get_scan(scan_id):
        conn = get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans WHERE scan_id = %s", (scan_id,))
        scan = cursor.fetchone()
        if not scan:
            return None

        cursor.execute("SELECT * FROM scan_results WHERE scan_id = %s ORDER BY port", (scan_id,))
        results = cursor.fetchall()

        cursor.execute("SELECT * FROM vulnerabilities WHERE scan_id = %s", (scan_id,))
        vulns = cursor.fetchall()

        # convert datetime objects to strings
        for key in scan:
            if isinstance(scan[key], datetime):
                scan[key] = scan[key].strftime('%Y-%m-%d %H:%M:%S')

        for r in results:
            for key in r:
                if isinstance(r[key], datetime):
                    r[key] = r[key].strftime('%Y-%m-%d %H:%M:%S')

        for v in vulns:
            for key in v:
                if isinstance(v[key], datetime):
                    v[key] = v[key].strftime('%Y-%m-%d %H:%M:%S')

        scan['results'] = results
        scan['vulnerabilities'] = vulns
        return scan

    @staticmethod
    def get_all_scans():
        conn = get_connection()
        if not conn:
            return []
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans ORDER BY created_at DESC LIMIT 50")
        scans = cursor.fetchall()
        for s in scans:
            for key in s:
                if isinstance(s[key], datetime):
                    s[key] = s[key].strftime('%Y-%m-%d %H:%M:%S')
        return scans


class PasswordQueries:

    @staticmethod
    def save_check(check_type, password_hash, score=None, is_breached=False, breach_count=0, feedback=''):
        conn = get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO password_checks (check_type, password_hash, strength_score, is_breached, breach_count, feedback)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (check_type, password_hash, score, int(is_breached), breach_count, feedback)
        )
        return cursor.lastrowid

    @staticmethod
    def save_code_finding(scan_path, finding):
        conn = get_connection()
        if not conn:
            return
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO code_scan_results (scan_path, file_path, line_number, matched_pattern, snippet, risk_level)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (scan_path, finding['file'], finding['line'],
             finding['pattern'], finding['snippet'], finding.get('risk_level', 'medium'))
        )


class ReportQueries:

    @staticmethod
    def create_report(title, report_type, summary, total_issues=0, critical=0, high=0, medium=0, low=0):
        conn = get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO reports (title, report_type, summary, total_issues, critical_count, high_count, medium_count, low_count)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (title, report_type, summary, total_issues, critical, high, medium, low)
        )
        return cursor.lastrowid

    @staticmethod
    def get_all_reports():
        conn = get_connection()
        if not conn:
            return []
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM reports ORDER BY generated_at DESC LIMIT 50")
        reports = cursor.fetchall()
        for r in reports:
            for key in r:
                if isinstance(r[key], datetime):
                    r[key] = r[key].strftime('%Y-%m-%d %H:%M:%S')
        return reports

    @staticmethod
    def get_report(report_id):
        conn = get_connection()
        if not conn:
            return None
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM reports WHERE report_id = %s", (report_id,))
        report = cursor.fetchone()
        if report:
            for key in report:
                if isinstance(report[key], datetime):
                    report[key] = report[key].strftime('%Y-%m-%d %H:%M:%S')
        return report
