import re
import math
import hashlib
import os
import requests
from config import HIBP_API_URL


class PasswordTools:

    def check_strength(self, password):
        """score a password 0-100 based on length, complexity, entropy"""
        score = 0
        feedback = []

        # length scoring (up to 30 pts)
        length = len(password)
        if length >= 16:
            score += 30
        elif length >= 12:
            score += 25
        elif length >= 8:
            score += 15
        elif length >= 6:
            score += 5
        else:
            feedback.append("Password is too short, use at least 8 characters")

        # character variety (up to 30 pts)
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'[0-9]', password))
        has_special = bool(re.search(r'[^a-zA-Z0-9]', password))

        variety = sum([has_lower, has_upper, has_digit, has_special])
        score += variety * 7  # max 28

        if not has_upper:
            feedback.append("Add uppercase letters")
        if not has_digit:
            feedback.append("Add numbers")
        if not has_special:
            feedback.append("Add special characters (!@#$%)")

        # entropy (up to 25 pts)
        charset_size = 0
        if has_lower: charset_size += 26
        if has_upper: charset_size += 26
        if has_digit: charset_size += 10
        if has_special: charset_size += 32

        if charset_size > 0 and length > 0:
            entropy = length * math.log2(charset_size)
            if entropy >= 60:
                score += 25
            elif entropy >= 40:
                score += 15
            elif entropy >= 28:
                score += 8

        # penalty for common patterns (up to -20)
        common_patterns = [
            r'12345', r'password', r'qwerty', r'abc123',
            r'letmein', r'admin', r'welcome', r'monkey',
            r'(.)\1{2,}',  # repeated chars like aaa
            r'(012|123|234|345|456|567|678|789)',  # sequential digits
        ]

        pattern_hits = 0
        for pattern in common_patterns:
            if re.search(pattern, password.lower()):
                pattern_hits += 1

        if pattern_hits > 0:
            penalty = min(pattern_hits * 10, 20)
            score -= penalty
            feedback.append("Avoid common patterns and sequences")

        # bonus for length + variety combo
        if length >= 12 and variety >= 3:
            score += 10
            if not feedback:
                feedback.append("Strong password!")

        score = max(0, min(100, score))

        # rating label
        if score >= 80:
            rating = "Strong"
        elif score >= 60:
            rating = "Good"
        elif score >= 40:
            rating = "Fair"
        elif score >= 20:
            rating = "Weak"
        else:
            rating = "Very Weak"

        if not feedback:
            feedback.append("Consider making it longer for extra security")

        return {
            'score': score,
            'rating': rating,
            'length': length,
            'entropy': round(entropy, 1) if charset_size > 0 and length > 0 else 0,
            'has_uppercase': has_upper,
            'has_lowercase': has_lower,
            'has_digits': has_digit,
            'has_special': has_special,
            'feedback': feedback
        }

    def check_breach(self, password):
        """check haveibeenpwned using k-anonymity (only sends first 5 chars of hash)"""
        sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix = sha1[:5]
        suffix = sha1[5:]

        try:
            resp = requests.get(HIBP_API_URL + prefix, timeout=5)
            if resp.status_code != 200:
                return {
                    'is_breached': False,
                    'breach_count': 0,
                    'error': f"API returned status {resp.status_code}"
                }

            # search through the returned hashes
            for line in resp.text.splitlines():
                hash_suffix, count = line.split(':')
                if hash_suffix == suffix:
                    return {
                        'is_breached': True,
                        'breach_count': int(count),
                        'message': f"This password has appeared in {int(count):,} data breaches!"
                    }

            return {
                'is_breached': False,
                'breach_count': 0,
                'message': "This password was not found in any known breaches."
            }

        except requests.exceptions.RequestException as e:
            return {
                'is_breached': False,
                'breach_count': 0,
                'error': f"Could not reach breach database: {str(e)}"
            }

    def scan_hardcoded_creds(self, directory):
        """walk a directory looking for hardcoded passwords/keys in source files"""
        patterns = [
            (r'password\s*=\s*["\'][^"\']+["\']', 'Hardcoded password assignment'),
            (r'passwd\s*=\s*["\'][^"\']+["\']', 'Hardcoded passwd assignment'),
            (r'secret\s*=\s*["\'][^"\']+["\']', 'Hardcoded secret'),
            (r'api[_-]?key\s*=\s*["\'][^"\']+["\']', 'Hardcoded API key'),
            (r'token\s*=\s*["\'][A-Za-z0-9+/=]{20,}["\']', 'Hardcoded token'),
            (r'private[_-]?key\s*=\s*["\'][^"\']+["\']', 'Hardcoded private key'),
            (r'aws[_-]?secret\s*=\s*["\'][^"\']+["\']', 'AWS secret key'),
            (r'jdbc:.*password=[^&\s]+', 'Database password in connection string'),
        ]

        # file extensions to check
        code_extensions = {
            '.py', '.java', '.js', '.ts', '.jsx', '.tsx',
            '.php', '.rb', '.go', '.cs', '.cpp', '.c', '.h',
            '.env', '.yml', '.yaml', '.json', '.xml', '.properties',
            '.cfg', '.conf', '.ini', '.toml'
        }

        # skip these dirs
        skip_dirs = {'node_modules', '.git', '__pycache__', 'venv', '.venv', 'dist', 'build', '.idea'}

        findings = []

        if not os.path.isdir(directory):
            return {'error': f"Directory not found: {directory}", 'findings': []}

        for root, dirs, files in os.walk(directory):
            # skip stuff we dont care about
            dirs[:] = [d for d in dirs if d not in skip_dirs]

            for filename in files:
                ext = os.path.splitext(filename)[1].lower()
                if ext not in code_extensions:
                    continue

                filepath = os.path.join(root, filename)

                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()

                    for line_num, line in enumerate(lines, 1):
                        for pattern, desc in patterns:
                            matches = re.finditer(pattern, line, re.IGNORECASE)
                            for match in matches:
                                snippet = line.strip()[:200]  # cap length
                                findings.append({
                                    'file': filepath,
                                    'line': line_num,
                                    'pattern': desc,
                                    'snippet': snippet,
                                    'risk_level': 'high' if 'password' in desc.lower() or 'secret' in desc.lower() else 'medium'
                                })
                except (PermissionError, OSError):
                    continue

        return {
            'directory': directory,
            'files_scanned': sum(1 for _ in os.walk(directory) for _ in _),
            'total_findings': len(findings),
            'findings': findings
        }
