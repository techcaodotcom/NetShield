# NetShield - Network Vulnerability Scanner & Password Security Toolkit

A security tool that scans networks for open ports and vulnerabilities, plus checks password strength and detects hardcoded credentials in source code.

**Stack:** Python (Flask) + Java (JavaFX) + MySQL (XAMPP)

## Setup

### 1. Database
- Start XAMPP and enable MySQL
- Open phpMyAdmin (http://localhost/phpmyadmin)
- Import `database/schema.sql` (creates `netshield` database with 6 tables)

### 2. Python Engine
```bash
cd python-engine
pip install -r requirements.txt
python app.py
```
Starts Flask server on http://localhost:5000

### 3. Java GUI
```bash
cd java-gui
mvn javafx:run
```
Opens the JavaFX dashboard window.

## Features

### Network Scanner
- TCP port scanning (configurable range, multi-threaded)
- Banner grabbing for service/version detection
- Vulnerability matching against known CVEs
- Risk scoring: info / low / medium / high / critical

### Password Tools
- **Strength Check** - scores passwords 0-100 (length, complexity, entropy, patterns)
- **Breach Check** - queries Have I Been Pwned API using k-anonymity (password never sent over network)
- **Code Scan** - walks a directory looking for hardcoded passwords, API keys, and secrets

### Reports
- Generate summary reports from scan data
- View report details
- Export to .txt file

## Architecture

```
JavaFX GUI  ──── HTTP (JSON) ────>  Python Flask API
   │                                      │
   │            JDBC                pymysql│
   └──────────────┐    ┌──────────────────┘
                  ▼    ▼
                  MySQL
```

Java sends requests to the Python Flask API. Python handles scanning logic and saves results to MySQL. Java reads results via API or directly from the database.

## Project Structure
```
NetShield/
├── database/schema.sql           # MySQL schema (6 tables)
├── python-engine/
│   ├── app.py                    # Flask API (10 endpoints)
│   ├── config.py                 # DB config, constants
│   ├── scanners/
│   │   ├── port_scanner.py       # Multi-threaded TCP scanner
│   │   ├── service_detect.py     # Banner grabbing
│   │   ├── vuln_checker.py       # CVE/vuln matching
│   │   └── password_tools.py     # Strength, breach, code scan
│   ├── database/
│   │   ├── db_connection.py      # PyMySQL connection
│   │   └── queries.py            # All DB operations
│   └── data/
│       ├── common_ports.json     # Port-to-service mapping
│       └── known_vulns.json      # Vulnerability database
└── java-gui/
    ├── pom.xml                   # Maven build (JavaFX, OkHttp, Gson, MySQL)
    └── src/main/java/com/netshield/
        ├── App.java              # JavaFX entry point
        ├── MainController.java   # Sidebar navigation
        ├── controllers/          # 5 screen controllers
        ├── models/               # ScanResult, PasswordCheck, Report
        ├── services/             # ApiClient, DatabaseService
        └── resources/
            ├── views/            # 6 FXML layouts
            └── styles/           # theme.css + dark.css
```

## API Endpoints
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /api/ping | Health check |
| POST | /api/scan/ports | Start port scan |
| GET | /api/scan/:id | Get scan results |
| GET | /api/scans | List all scans |
| POST | /api/password/check | Check password strength |
| POST | /api/password/breach | Check HIBP breach |
| POST | /api/code-scan | Scan directory for hardcoded creds |
| GET | /api/reports | List reports |
| POST | /api/reports/generate | Generate new report |
| GET | /api/dashboard/stats | Dashboard summary |

## Requirements
- Python 3.10+
- Java 17+
- Maven
- XAMPP (MySQL)
