from flask import Flask, request, jsonify
from flask_cors import CORS
import hashlib
import threading
from datetime import datetime

from config import PORT, DEBUG
from scanners import PortScanner, ServiceDetector, VulnChecker, PasswordTools
from database.queries import ScanQueries, PasswordQueries, ReportQueries

app = Flask(__name__)
CORS(app)

pwd_tools = PasswordTools()
vuln_checker = VulnChecker()


# ─── health check ────────────────────────────────────────────────────
@app.route('/api/ping', methods=['GET'])
def ping():
    return jsonify({'status': 'ok', 'message': 'NetShield engine running'})


# ─── port scanning ───────────────────────────────────────────────────
@app.route('/api/scan/ports', methods=['POST'])
def start_scan():
    data = request.get_json()
    if not data or 'target' not in data:
        return jsonify({'error': 'target is required'}), 400

    target = data['target']
    port_start = data.get('port_start', 1)
    port_end = data.get('port_end', 1024)
    scan_type = data.get('scan_type', 'port_scan')

    # validate
    try:
        port_start = int(port_start)
        port_end = int(port_end)
    except (ValueError, TypeError):
        return jsonify({'error': 'invalid port range'}), 400

    if port_start < 1 or port_end > 65535 or port_start > port_end:
        return jsonify({'error': 'port range must be 1-65535'}), 400

    # create scan record
    scan_id = ScanQueries.create_scan(target, scan_type, f"{port_start}-{port_end}")
    if not scan_id:
        return jsonify({'error': 'failed to create scan record'}), 500

    # run scan in background thread so we can return immediately
    def run_scan():
        try:
            scanner = PortScanner(target, port_start, port_end)
            results = scanner.run()

            # service detection on open ports
            if results['open_ports']:
                detector = ServiceDetector(target)
                detector.detect_services(results['open_ports'])

                # vuln matching
                vulns = vuln_checker.check(results['open_ports'])

                # save to db
                for port_data in results['open_ports']:
                    result_id = ScanQueries.save_result(scan_id, port_data)

                    # save any vulns for this port
                    for v in vulns:
                        if v['port'] == port_data['port'] and result_id:
                            ScanQueries.save_vulnerability(result_id, scan_id, v)

            ScanQueries.update_scan_status(
                scan_id, 'completed',
                results['total_scanned'],
                results['open_count']
            )
        except Exception as e:
            print(f"Scan error: {e}")
            ScanQueries.update_scan_status(scan_id, 'failed')

    thread = threading.Thread(target=run_scan)
    thread.start()

    return jsonify({
        'scan_id': scan_id,
        'status': 'running',
        'message': f'Scanning {target} ports {port_start}-{port_end}'
    })


@app.route('/api/scan/<int:scan_id>', methods=['GET'])
def get_scan(scan_id):
    scan = ScanQueries.get_scan(scan_id)
    if not scan:
        return jsonify({'error': 'scan not found'}), 404
    return jsonify(scan)


@app.route('/api/scans', methods=['GET'])
def get_all_scans():
    scans = ScanQueries.get_all_scans()
    return jsonify(scans)


# ─── password tools ──────────────────────────────────────────────────
@app.route('/api/password/check', methods=['POST'])
def check_password():
    data = request.get_json()
    if not data or 'password' not in data:
        return jsonify({'error': 'password is required'}), 400

    password = data['password']
    result = pwd_tools.check_strength(password)

    # save to db (store hash, not the actual password)
    pw_hash = hashlib.sha256(password.encode()).hexdigest()[:16]
    feedback_str = '; '.join(result['feedback'])
    PasswordQueries.save_check('strength', pw_hash, score=result['score'], feedback=feedback_str)

    return jsonify(result)


@app.route('/api/password/breach', methods=['POST'])
def check_breach():
    data = request.get_json()
    if not data or 'password' not in data:
        return jsonify({'error': 'password is required'}), 400

    password = data['password']
    result = pwd_tools.check_breach(password)

    pw_hash = hashlib.sha256(password.encode()).hexdigest()[:16]
    PasswordQueries.save_check(
        'breach', pw_hash,
        is_breached=result.get('is_breached', False),
        breach_count=result.get('breach_count', 0),
        feedback=result.get('message', result.get('error', ''))
    )

    return jsonify(result)


@app.route('/api/code-scan', methods=['POST'])
def code_scan():
    data = request.get_json()
    if not data or 'directory' not in data:
        return jsonify({'error': 'directory path is required'}), 400

    directory = data['directory']
    result = pwd_tools.scan_hardcoded_creds(directory)

    if 'error' not in result:
        for finding in result['findings']:
            PasswordQueries.save_code_finding(directory, finding)

    return jsonify(result)


# ─── reports ─────────────────────────────────────────────────────────
@app.route('/api/reports', methods=['GET'])
def get_reports():
    reports = ReportQueries.get_all_reports()
    return jsonify(reports)


@app.route('/api/reports/generate', methods=['POST'])
def generate_report():
    data = request.get_json() or {}
    report_type = data.get('type', 'full')

    # gather stats for the report
    scans = ScanQueries.get_all_scans()
    total_issues = 0
    critical = high = medium = low = 0

    summary_parts = []

    if report_type in ('full', 'network_scan'):
        completed_scans = [s for s in scans if s['status'] == 'completed']
        summary_parts.append(f"Network scans completed: {len(completed_scans)}")

        # count vulns from recent scans
        for scan in completed_scans[:10]:
            scan_detail = ScanQueries.get_scan(scan['scan_id'])
            if scan_detail and scan_detail.get('vulnerabilities'):
                for v in scan_detail['vulnerabilities']:
                    total_issues += 1
                    sev = v.get('severity', 'low')
                    if sev == 'critical': critical += 1
                    elif sev == 'high': high += 1
                    elif sev == 'medium': medium += 1
                    else: low += 1

    summary_parts.append(f"Total issues: {total_issues}")
    summary_parts.append(f"Critical: {critical}, High: {high}, Medium: {medium}, Low: {low}")

    title = f"NetShield Report - {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    summary = '\n'.join(summary_parts)

    report_id = ReportQueries.create_report(
        title, report_type, summary,
        total_issues, critical, high, medium, low
    )

    if report_id:
        report = ReportQueries.get_report(report_id)
        return jsonify(report)
    else:
        return jsonify({'error': 'failed to generate report'}), 500


@app.route('/api/dashboard/stats', methods=['GET'])
def dashboard_stats():
    """summary stats for the dashboard"""
    scans = ScanQueries.get_all_scans()
    reports = ReportQueries.get_all_reports()

    total_scans = len(scans)
    completed = len([s for s in scans if s['status'] == 'completed'])
    running = len([s for s in scans if s['status'] == 'running'])
    total_open_ports = sum(s.get('open_ports_found', 0) for s in scans)

    # count all vulns
    total_vulns = 0
    severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for scan in scans[:20]:
        detail = ScanQueries.get_scan(scan['scan_id'])
        if detail and detail.get('vulnerabilities'):
            for v in detail['vulnerabilities']:
                total_vulns += 1
                sev = v.get('severity', 'info')
                if sev in severity_counts:
                    severity_counts[sev] += 1

    recent_scans = scans[:5]

    return jsonify({
        'total_scans': total_scans,
        'completed_scans': completed,
        'running_scans': running,
        'total_open_ports': total_open_ports,
        'total_vulnerabilities': total_vulns,
        'severity_counts': severity_counts,
        'total_reports': len(reports),
        'recent_scans': recent_scans
    })


if __name__ == '__main__':
    print("=" * 50)
    print("  NetShield Scan Engine")
    print(f"  Running on http://localhost:{PORT}")
    print("=" * 50)
    app.run(host='0.0.0.0', port=PORT, debug=DEBUG)
