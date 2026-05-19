# FixForge AI Project Documentation

## 1. Project Overview

FixForge AI is a full-stack DevSecOps and vulnerability intelligence platform. It helps developers and security teams scan source code, repositories, and dependency manifests, then turns the real scan results into dashboard metrics, vulnerability queues, remediation guidance, compliance summaries, analytics, and assistant context.

The application is built to avoid paid APIs. AI-style security analysis runs through a local deterministic vulnerability engine by default, with optional Ollama support for local LLM responses. Public vulnerability intelligence uses free sources such as OSV and NVD when available.

## 2. Main Goals

- Detect insecure coding patterns in live code snippets.
- Scan public GitHub repositories or local project folders.
- Analyze dependency manifests for known CVEs and malicious or risky package signals.
- Show dashboards and analytics from real scan data only.
- Prioritize vulnerabilities by severity, exploit probability, exposure, and business impact.
- Provide remediation guidance and secure coding explanations.
- Support compliance reporting from real findings.
- Provide a security assistant that uses the current scan context.

## 3. Monorepo Structure

```text
C:\fixforge2
├── client
│   ├── React + Vite frontend
│   ├── Tailwind CSS styling
│   ├── Monaco Editor
│   ├── Recharts dashboards
│   └── jsPDF report generation
├── server
│   ├── Node.js + Express API
│   ├── Authentication
│   ├── Code scanning engine
│   ├── Repository scanner
│   ├── Dependency scanner
│   └── Runtime findings store
├── shared
│   └── Shared constants
├── README.md
└── .env.example
```

## 4. Tech Stack

### Frontend

- React
- Vite
- Tailwind CSS
- Monaco Editor
- Recharts
- Lucide React icons
- jsPDF
- React Router

### Backend

- Node.js
- Express
- CORS
- dotenv
- Native fetch APIs
- HMAC-signed JWT-style auth token in httpOnly cookie

### Security Intelligence

- Local rule-based vulnerability scanner
- Optional local Ollama model
- OSV.dev API for dependency advisories
- NVD CVE API for threat intelligence when reachable

## 5. Authentication

The app includes local built-in users for development:

```text
admin@fixforge.ai / password123
dev@fixforge.ai / password123
security@fixforge.ai / password123
```

When a user logs in, the server issues an HMAC-signed token and stores it in an httpOnly cookie named `fixforge_token`. The frontend uses same-origin `/api` calls through the Vite proxy, which avoids browser CORS and localhost resolution issues.

## 6. Real Data Policy

The application does not seed fake dashboard, repository, analytics, compliance, vulnerability, or CVE data.

All operational metrics are derived from:

- Code scans run in the Live Code Scanner.
- Repository scans run from public GitHub URLs.
- Repository scans run from local folder paths.
- Dependency scans run from pasted manifests.
- Live public API responses where available.

If no scans have been run, dashboard and analytics modules show empty states instead of fake data.

## 7. Frontend Pages

### Dashboard

The Dashboard is the main command center. It includes a launchpad with cards for:

- Dashboard
- Analytics
- Live Code Scan
- GitHub / Local Repo Scan
- Dependency Scan
- Security Assistant

It also shows:

- Organization Security Score
- Critical / High / Medium / Low counts
- Total scans
- Total findings
- Open findings
- Scan trend chart
- Severity mix chart
- Recent scan activity
- Scanned repository list
- Compliance scores
- MTTR
- Top vulnerability types
- Language-wise breakdown

Every metric is calculated from real scan findings.

### Live Code Scanner

The Live Code Scanner uses Monaco Editor. Users can choose a language and paste code. The backend analyzes the code for:

- SQL Injection
- XSS
- Command Injection
- Hardcoded Credentials
- Buffer Overflow
- Insecure API Calls
- Auth Flaws

Results include:

- Vulnerability type
- Severity
- Line number
- Explanation
- Secure fix
- Confidence score
- Before/after snippet
- Secure coding score

The findings are persisted into the runtime findings store so dashboard, analytics, compliance, vulnerabilities, remediation, and assistant context update immediately.

### Repository Scanner

The Repository Scanner supports two real scanning modes:

1. Public GitHub URL scan
2. Local folder path scan

For GitHub scans, the server reads public repository files through GitHub APIs and raw file URLs. For local scans, the server reads files from the folder path on the machine running the backend.

Supported scanned file extensions include:

```text
.js, .jsx, .ts, .tsx, .py, .java, .cpp, .c, .h, .go, .rs
```

Ignored folders include:

```text
node_modules, dist, build, vendor, coverage, .git
```

Repository findings feed into the platform immediately.

### Dependency Scanner

The Dependency Scanner accepts pasted dependency manifests:

- package.json
- requirements.txt
- pom.xml
- Dockerfile-style input

It parses packages, queries OSV where possible, and detects possible typosquatting signals. Findings are stored as real platform vulnerabilities.

### Vulnerability Prioritization

The Vulnerabilities page lists all real findings. It supports severity filtering and ranks items by:

- Severity
- Exploit probability
- Business impact
- Internet exposure

Each finding includes an actionable summary.

### Remediation

The Remediation page shows real open findings with:

- Severity
- Vulnerability type
- Explanation
- Affected file and line
- Suggested fix

Automatic PR creation is intentionally disabled unless a real provider write token and branch target are configured.

### Analytics

Analytics are generated from real findings only:

- Repository heatmap
- Language-wise vulnerability breakdown
- Top vulnerability types donut chart
- Attack surface visualization
- Developer leaderboard

### Compliance

Compliance results are calculated from actual findings. Standards include:

- OWASP
- GDPR
- PCI-DSS
- ISO 27001
- SOC 2

The Compliance page can generate a PDF audit report using jsPDF.

### Threat Intelligence

Threat Intelligence fetches live critical CVEs from NVD when the public API is reachable. It does not show fake fallback CVEs.

### AI Security Assistant

The Assistant answers DevSecOps and secure coding questions using current scan findings as context. If Ollama is configured, it can call a local LLM. Otherwise, it uses the local platform context response path.

### Predictive Intelligence

Predictive Intelligence calculates risk from submitted code patterns. It does not show fake historical accuracy unless real historical labels exist.

## 8. Backend API Routes

### Auth

```text
POST /api/auth/login
POST /api/auth/register
POST /api/auth/logout
GET  /api/auth/session
```

### Dashboard

```text
GET /api/dashboard/metrics
```

### Scanning

```text
POST /api/scan/code
POST /api/scan/repo
POST /api/scan/dependencies
```

### Jobs

```text
GET /api/jobs/:id
```

### Repositories

```text
GET /api/repositories
GET /api/repositories/:id
```

### Vulnerabilities

```text
GET  /api/vulnerabilities
POST /api/vulnerabilities/bulk
```

### Remediation

```text
POST /api/remediation/apply
```

### Compliance

```text
GET /api/compliance
GET /api/compliance/:standard
```

### Threats

```text
GET /api/threats/feed
```

### Assistant and Prediction

```text
POST /api/assistant/chat
POST /api/predict
```

### CI/CD

```text
POST /api/webhook/scan
```

## 9. Data Flow

### Code Scan Flow

```text
User pastes code
→ Frontend POST /api/scan/code
→ Server scans code
→ Findings are persisted
→ Dashboard updates
→ Vulnerabilities page updates
→ Analytics updates
→ Compliance updates
→ Assistant context updates
```

### Repository Scan Flow

```text
User enters GitHub URL or local folder
→ Frontend POST /api/scan/repo
→ Server collects files
→ Server scans supported source files
→ Repository summary is stored
→ Findings are stored
→ Dashboard and analytics update
```

### Dependency Scan Flow

```text
User pastes manifest
→ Frontend POST /api/scan/dependencies
→ Server parses dependencies
→ Server queries OSV when available
→ Findings are stored
→ Dashboard and vulnerability queue update
```

## 10. Security Scoring

Repository and scan scores begin at 100 and decrease based on finding severity:

- Critical findings have the highest penalty.
- High findings have a strong penalty.
- Medium and Low findings have smaller penalties.

The organization security score is the average score across scanned sources.

## 11. Compliance Scoring

Compliance scores are calculated from open findings mapped to each standard:

- OWASP maps injection, XSS, auth, and insecure API findings.
- GDPR maps secrets, credentials, PII, and privacy-related findings.
- PCI-DSS maps critical issues, SQL injection, credentials, and secrets.
- ISO 27001 maps all open risk findings.
- SOC 2 maps critical and high findings.

## 12. Real-Time Behavior

The dashboard and analytics pages poll the backend periodically. After a scan completes, the updated findings store is reflected in:

- Dashboard summary cards
- Trend charts
- Severity charts
- Analytics charts
- Vulnerability queue
- Compliance summaries
- Remediation queue

## 13. Setup Instructions

Install dependencies:

```bash
npm install
```

If PowerShell blocks npm:

```bash
npm.cmd install
```

Start the app:

```bash
npm run dev
```

Or:

```bash
npm.cmd run dev
```

Open:

```text
http://localhost:5173
```

Backend runs on:

```text
http://localhost:4000
```

## 14. Optional Ollama AI

By default, no paid AI API is required.

To use local Ollama:

```env
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.1
```

The app remains usable without Ollama.

## 15. Current Limitations

- Runtime data is stored in memory. It resets when the backend restarts.
- Automatic GitHub PR creation is disabled until a real provider token and branch workflow are configured.
- GitHub scanning supports public repositories by default.
- NVD and OSV depend on public API availability.
- Historical MTTR requires findings to be marked fixed over time.

## 16. Future Improvements

- PostgreSQL persistence for users, repositories, findings, and compliance records.
- MongoDB for scan logs and raw scanner output.
- Redis/BullMQ for distributed repository scans.
- GitHub/GitLab/Bitbucket provider integrations with OAuth.
- Real pull request creation and patch branches.
- SARIF export for CI/CD.
- Persistent audit trail.
- Role-based UI permissions.
- Docker deployment.

## 17. Summary

FixForge AI is a real-time DevSecOps platform focused on practical secure development workflows. It gives developers a live scanner, repository scanner, dependency intelligence, vulnerability prioritization, analytics, compliance mapping, remediation guidance, and a security assistant, while keeping all displayed metrics tied to real scans instead of demo data.
