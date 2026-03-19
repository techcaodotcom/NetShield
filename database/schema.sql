-- NetShield Database Schema
-- Run this in phpMyAdmin or MySQL CLI

CREATE DATABASE IF NOT EXISTS netshield;
USE netshield;

-- each scan session
CREATE TABLE scans (
    scan_id INT AUTO_INCREMENT PRIMARY KEY,
    target VARCHAR(255) NOT NULL,
    scan_type ENUM('port_scan', 'service_detect', 'full_scan') DEFAULT 'port_scan',
    port_range VARCHAR(50) DEFAULT '1-1024',
    status ENUM('pending', 'running', 'completed', 'failed') DEFAULT 'pending',
    total_ports_scanned INT DEFAULT 0,
    open_ports_found INT DEFAULT 0,
    started_at DATETIME,
    completed_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- open ports found during scan
CREATE TABLE scan_results (
    result_id INT AUTO_INCREMENT PRIMARY KEY,
    scan_id INT NOT NULL,
    port INT NOT NULL,
    protocol VARCHAR(10) DEFAULT 'TCP',
    state VARCHAR(20) DEFAULT 'open',
    service VARCHAR(100),
    version VARCHAR(200),
    banner TEXT,
    risk_level ENUM('info', 'low', 'medium', 'high', 'critical') DEFAULT 'info',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- matched vulnerabilities
CREATE TABLE vulnerabilities (
    vuln_id INT AUTO_INCREMENT PRIMARY KEY,
    result_id INT NOT NULL,
    scan_id INT NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    severity ENUM('info', 'low', 'medium', 'high', 'critical') DEFAULT 'medium',
    cve_id VARCHAR(20),
    recommendation TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (result_id) REFERENCES scan_results(result_id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

-- password strength / breach check logs
CREATE TABLE password_checks (
    check_id INT AUTO_INCREMENT PRIMARY KEY,
    check_type ENUM('strength', 'breach') NOT NULL,
    password_hash VARCHAR(64),
    strength_score INT,
    is_breached TINYINT(1) DEFAULT 0,
    breach_count INT DEFAULT 0,
    feedback TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- hardcoded credential findings
CREATE TABLE code_scan_results (
    finding_id INT AUTO_INCREMENT PRIMARY KEY,
    scan_path VARCHAR(500) NOT NULL,
    file_path VARCHAR(500) NOT NULL,
    line_number INT,
    matched_pattern VARCHAR(255),
    snippet TEXT,
    risk_level ENUM('low', 'medium', 'high') DEFAULT 'medium',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- generated reports
CREATE TABLE reports (
    report_id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    report_type ENUM('network_scan', 'password_audit', 'code_scan', 'full') DEFAULT 'full',
    summary TEXT,
    total_issues INT DEFAULT 0,
    critical_count INT DEFAULT 0,
    high_count INT DEFAULT 0,
    medium_count INT DEFAULT 0,
    low_count INT DEFAULT 0,
    generated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
