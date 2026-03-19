import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import json
import os
from config import DEFAULT_TIMEOUT, DEFAULT_THREAD_COUNT, DATA_DIR


class PortScanner:
    def __init__(self, target, port_start=1, port_end=1024, threads=DEFAULT_THREAD_COUNT):
        self.target = target
        self.port_start = port_start
        self.port_end = port_end
        self.threads = threads
        self.timeout = DEFAULT_TIMEOUT
        self.results = []
        self.lock = threading.Lock()

        # load known port info
        ports_file = os.path.join(DATA_DIR, 'common_ports.json')
        with open(ports_file, 'r') as f:
            self.common_ports = json.load(f)

    def scan_port(self, port):
        """try to connect to a single port, return info if open"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            result = sock.connect_ex((self.target, port))
            if result == 0:
                # port is open, figure out what service it might be
                service_info = self.common_ports.get(str(port), {})
                service_name = service_info.get('service', 'Unknown')
                description = service_info.get('description', '')

                port_data = {
                    'port': port,
                    'state': 'open',
                    'protocol': 'TCP',
                    'service': service_name,
                    'description': description,
                    'banner': None,
                    'version': None,
                    'risk_level': self._assess_basic_risk(port, service_name)
                }

                with self.lock:
                    self.results.append(port_data)

                return port_data
        except (socket.timeout, socket.error):
            pass
        finally:
            sock.close()

        return None

    def _assess_basic_risk(self, port, service):
        """quick risk assessment based on port/service alone"""
        # high risk services
        high_risk = ['Telnet', 'FTP', 'SMB', 'RDP', 'VNC', 'Redis', 'MongoDB']
        medium_risk = ['HTTP', 'HTTP-Proxy', 'MySQL', 'PostgreSQL', 'MSSQL', 'Oracle DB']

        if service in high_risk:
            return 'high'
        elif service in medium_risk:
            return 'medium'
        elif service in ['HTTPS', 'SSH', 'IMAPS', 'POP3S']:
            return 'info'
        else:
            return 'low'

    def run(self):
        """scan all ports in range using thread pool"""
        self.results = []
        start_time = time.time()

        total = self.port_end - self.port_start + 1

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self.scan_port, port): port
                for port in range(self.port_start, self.port_end + 1)
            }

            for future in as_completed(futures):
                try:
                    future.result()
                except Exception:
                    pass  # individual port failures are fine

        elapsed = round(time.time() - start_time, 2)

        # sort by port number
        self.results.sort(key=lambda x: x['port'])

        return {
            'target': self.target,
            'port_range': f"{self.port_start}-{self.port_end}",
            'total_scanned': total,
            'open_count': len(self.results),
            'elapsed_seconds': elapsed,
            'open_ports': self.results
        }
