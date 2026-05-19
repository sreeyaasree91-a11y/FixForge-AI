# FixForge AI

FixForge AI is a full-stack DevSecOps and vulnerability intelligence platform for secure code review, dependency scanning, remediation workflows, CI/CD security gates, compliance reporting, threat intelligence, and developer security assistance.

This build intentionally avoids paid AI APIs. It uses a free local AI path:

- Default: deterministic local vulnerability analyzer, no key required
- Optional: Ollama via `AI_PROVIDER=ollama` for local LLM responses
- Free intelligence sources: OSV.dev and NVD where network access is available

## Monorepo

- `client` - React + Vite + Tailwind CSS, Monaco Editor, Recharts, jsPDF
- `server` - Node.js + Express REST API
- `shared` - shared constants

## Core Features

- SOC dashboard with security score, severity cards, trends, MTTR, compliance widgets
- Monaco secure code editor with vulnerability findings, secure fixes, confidence, score, and diff snippets
- Repository scanner with provider-token UI and background job API
- Dependency scanner for `package.json`, `requirements.txt`, `pom.xml`, and Dockerfile-style input
- Prioritized vulnerability queue with filters and bulk-update backend
- Remediation workflow with generated fix explanation and PR-link response
- CI/CD webhook endpoint at `POST /api/webhook/scan`
- Analytics dashboards with Recharts
- Compliance engine with PDF report generation
- Threat feed using NVD when available, with a resilient local feed fallback
- Security assistant powered by Ollama when configured, otherwise local platform context responses
- Predictive intelligence risk scoring
- Login/register with JWT-compatible HMAC token stored in an httpOnly cookie

## Built-in Local Users

- `admin@fixforge.ai` / `password123`
- `dev@fixforge.ai` / `password123`
- `security@fixforge.ai` / `password123`

No dashboard, analytics, repository, vulnerability, compliance, or CVE data is seeded. Those screens start empty and populate only from real scans or live public API responses.

## Setup

```bash
npm install
copy .env.example .env
npm run dev
```

Frontend: `http://localhost:5173`  
Backend: `http://localhost:4000`

## Optional Local AI With Ollama

Install Ollama, pull a model, then set:

```env
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.1
```

The app remains fully usable without Ollama. Code scanning still works through the local analyzer.

## API Routes

- `POST /api/auth/login`
- `POST /api/auth/register`
- `POST /api/auth/logout`
- `GET /api/auth/session`
- `GET /api/dashboard/metrics`
- `POST /api/scan/code`
- `POST /api/scan/repo`
- `GET /api/jobs/:id`
- `POST /api/scan/dependencies`
- `GET /api/repositories`
- `GET /api/repositories/:id`
- `GET /api/vulnerabilities`
- `POST /api/vulnerabilities/bulk`
- `POST /api/remediation/apply`
- `GET /api/compliance`
- `GET /api/compliance/:standard`
- `GET /api/threats/feed`
- `POST /api/assistant/chat`
- `POST /api/predict`
- `POST /api/webhook/scan`

## Architecture

The browser app authenticates through the Express API. The API issues an httpOnly cookie token, serves security metrics and vulnerability intelligence, runs code scans through the free local analyzer or Ollama, queries OSV/NVD for public vulnerability data, and queues repository/webhook scan jobs in an in-process queue. The queue is intentionally adapter-shaped so Redis/BullMQ can be added without changing the route contracts.

For production hardening, connect PostgreSQL for structured data, MongoDB for scan logs, and Redis/BullMQ for distributed workers. The current code keeps those boundaries clear while remaining runnable on a clean machine with no paid services.
