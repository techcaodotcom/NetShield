import socket


class ServiceDetector:
    """grabs banners from open ports to identify service versions"""

    def __init__(self, target, timeout=2):
        self.target = target
        self.timeout = timeout

        # some services need us to send something first
        self.probes = {
            80: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
            443: b"",
            8080: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
            21: b"",      # FTP sends banner automatically
            22: b"",      # SSH sends banner automatically
            25: b"",      # SMTP sends banner
            110: b"",     # POP3 sends banner
            143: b"",     # IMAP sends banner
            3306: b"",    # MySQL sends handshake
        }

    def grab_banner(self, port):
        """connect to port and try to read a banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((self.target, port))

            # send probe if we have one for this port
            probe = self.probes.get(port, b"")
            if probe:
                probe = probe.replace(b"target", self.target.encode())
                sock.send(probe)

            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()

            if banner:
                version = self._extract_version(banner, port)
                return {
                    'banner': banner[:500],  # cap it
                    'version': version
                }
        except (socket.timeout, socket.error, ConnectionRefusedError):
            pass

        return {'banner': None, 'version': None}

    def _extract_version(self, banner, port):
        """try to pull a version string from the banner"""
        banner_lower = banner.lower()

        # SSH: usually starts with SSH-2.0-OpenSSH_8.x
        if banner.startswith('SSH-'):
            parts = banner.split('-')
            if len(parts) >= 3:
                return parts[2].split()[0]

        # HTTP: look for Server header
        if 'server:' in banner_lower:
            for line in banner.split('\n'):
                if line.lower().startswith('server:'):
                    return line.split(':', 1)[1].strip()

        # FTP: 220 banner
        if banner.startswith('220'):
            return banner[4:].strip().split('\n')[0]

        # MySQL handshake has version in it
        if port == 3306 and '.' in banner:
            # version is usually near the start of the handshake
            for part in banner.split('\x00'):
                if '.' in part and any(c.isdigit() for c in part):
                    cleaned = ''.join(c for c in part if c.isalnum() or c in '.-_')
                    if cleaned:
                        return cleaned
                    break

        # generic: just return first line if it has version-looking stuff
        first_line = banner.split('\n')[0]
        if any(c.isdigit() for c in first_line) and '.' in first_line:
            return first_line[:100]

        return None

    def detect_services(self, open_ports):
        """run banner grab on a list of open port dicts, enrich them"""
        for port_info in open_ports:
            port_num = port_info['port']
            detection = self.grab_banner(port_num)

            if detection['banner']:
                port_info['banner'] = detection['banner']
            if detection['version']:
                port_info['version'] = detection['version']

        return open_ports
