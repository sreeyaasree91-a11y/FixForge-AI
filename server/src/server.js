const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const dotenv = require("dotenv");
const { issueToken, parseCookies, publicUser, saveUsers, users, verifyToken } = require("./auth");
const { assistantAnswer, predictRisk, scanCode } = require("./ai");
const { scanDependencies } = require("./dependencies");
const {
  appendScanFindings,
  complianceScore,
  createJob,
  jobs,
  meanTimeToRepairHours,
  repositories,
  scanActivity,
  scoreFromFindings,
  vulnerabilities
} = require("./data");
const { scanRepository } = require("./repoScanner");

dotenv.config({ path: "../.env" });

const app = express();
const port = Number(process.env.PORT || 4000);
const frontendUrl = process.env.FRONTEND_URL || "http://localhost:5173";
const jwtSecret = process.env.JWT_SECRET || "fixforge-local-secret-change-me";

app.use(cors({ origin: frontendUrl, credentials: true }));
app.use(express.json({ limit: "5mb" }));

function auth(req, _res, next) {
  const token = parseCookies(req).fixforge_token;
  req.user = verifyToken(token, jwtSecret);
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: "Authentication required" });
  next();
}

app.use(auth);

function normalizeSeverity(value) {
  const severity = String(value || "medium").toLowerCase();
  if (severity === "moderate") return "medium";
  if (["critical", "high", "medium", "low"].includes(severity)) return severity;
  return "medium";
}

app.get("/api/health", (_req, res) => res.json({ ok: true, ai: process.env.AI_PROVIDER === "ollama" ? "ollama" : "free-rule-engine" }));

app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body || {};
  const user = users.find((item) => item.email === email && item.password === password);
  if (!user) return res.status(401).json({ error: "Invalid email or password" });
  const token = issueToken(user, jwtSecret);
  res.setHeader("Set-Cookie", `fixforge_token=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800`);
  res.json({ user: publicUser(user) });
});

app.post("/api/auth/register", (req, res) => {
  const { email, password, name = "New User", role = "Developer" } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: "Email and password are required" });
  if (users.some((item) => item.email === email)) return res.status(409).json({ error: "User already exists" });
  const allowedRoles = ["Developer", "Security Engineer"];
  const user = { id: `u-${Date.now()}`, email, password, role: allowedRoles.includes(role) ? role : "Developer", name };
  users.push(user);
  saveUsers();
  const token = issueToken(user, jwtSecret);
  res.setHeader("Set-Cookie", `fixforge_token=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800`);
  res.json({ user: publicUser(user) });
});

app.post("/api/auth/logout", (_req, res) => {
  res.setHeader("Set-Cookie", "fixforge_token=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
  res.json({ ok: true });
});

app.get("/api/auth/session", (req, res) => {
  res.json({ user: req.user || null });
});

app.get("/api/dashboard/metrics", requireAuth, (_req, res) => {
  const open = vulnerabilities.filter((item) => item.status === "open");
  const counts = Object.fromEntries(["critical", "high", "medium", "low"].map((sev) => [sev, open.filter((item) => item.severity === sev).length]));
  const trendMap = new Map();
  for (const item of vulnerabilities) {
    const day = item.createdAt.slice(0, 10);
    const row = trendMap.get(day) || { day, critical: 0, high: 0, medium: 0, low: 0 };
    if (row[item.severity] !== undefined) row[item.severity] += 1;
    trendMap.set(day, row);
  }
  const trend = Array.from(trendMap.values()).sort((a, b) => a.day.localeCompare(b.day));
  const avgScore = repositories.length
    ? Math.round(repositories.reduce((sum, repo) => sum + repo.score, 0) / repositories.length)
    : 100;
  const topTypes = Object.values(open.reduce((acc, item) => {
    acc[item.type] ||= { type: item.type, count: 0 };
    acc[item.type].count += 1;
    return acc;
  }, {})).sort((a, b) => b.count - a.count).slice(0, 5);
  const languageBreakdown = Object.values(open.reduce((acc, item) => {
    acc[item.language] ||= { language: item.language || "unknown", count: 0 };
    acc[item.language].count += 1;
    return acc;
  }, {})).sort((a, b) => b.count - a.count);
  const complianceScores = {
    OWASP: complianceScore("owasp").score,
    "PCI-DSS": complianceScore("pci-dss").score,
    GDPR: complianceScore("gdpr").score
  };
  res.json({
    securityScore: avgScore,
    counts,
    activity: scanActivity,
    topRepositories: [...repositories].sort((a, b) => a.score - b.score).slice(0, 5),
    trend,
    mttrHours: meanTimeToRepairHours(),
    complianceScores,
    topTypes,
    languageBreakdown,
    totalScans: repositories.length,
    totalFindings: vulnerabilities.length,
    openFindings: open.length
  });
});

app.post("/api/scan/code", requireAuth, async (req, res) => {
  const { code = "", language = "javascript" } = req.body || {};
  const result = await scanCode(code, language);
  const repositoryId = `code:${req.user.sub}`;
  const findings = (result.vulnerabilities || []).map((finding) => ({
    ...finding,
    id: crypto.randomUUID(),
    repositoryId,
    repository: "Code Editor Scan",
    provider: "Monaco Editor",
    language,
    file: `editor.${language}`,
    status: "open",
    assignee: req.user.name || "Current user",
    developer: req.user.email,
    exploitProbability: finding.severity === "critical" ? 85 : finding.severity === "high" ? 65 : 35,
    businessImpact: finding.severity === "critical" ? 75 : 45,
    internetExposure: false,
    createdAt: new Date().toISOString()
  }));
  appendScanFindings(
    {
      id: repositoryId,
      name: "Code Editor Scan",
      provider: "Monaco Editor",
      language,
      lastScan: new Date().toISOString(),
      score: result.score,
      status: findings.length ? "open" : "clean",
      filesScanned: 1,
      findingCount: findings.length
    },
    findings
  );
  res.json({ ...result, persisted: true });
});

app.post("/api/scan/repo", requireAuth, async (req, res) => {
  try {
    const token = req.body?.token || process.env.GITHUB_TOKEN || "";
    const result = await scanRepository({ ...(req.body || {}), token });
    res.json(result);
  } catch (error) {
    res.status(400).json({ error: error.message || "Repository scan failed" });
  }
});

app.get("/api/jobs/:id", requireAuth, (req, res) => {
  const job = jobs.get(req.params.id);
  if (!job) return res.status(404).json({ error: "Job not found" });
  res.json(job);
});

app.post("/api/scan/dependencies", requireAuth, async (req, res) => {
  const result = await scanDependencies(req.body?.manifest || "");
  const repositoryId = `dependencies:${req.user.sub}`;
  const findings = (result.findings || []).map((finding) => ({
    id: crypto.randomUUID(),
    type: "Dependency CVE",
    severity: normalizeSeverity(finding.severity),
    line: 1,
    explanation: finding.summary,
    fix: `Upgrade ${finding.package} to ${finding.safeVersion}`,
    confidence: 92,
    before: `${finding.package}@${finding.currentVersion}`,
    after: `${finding.package}@${finding.safeVersion}`,
    repositoryId,
    repository: "Dependency Manifest Scan",
    provider: "OSV",
    language: finding.ecosystem,
    file: "submitted manifest",
    status: "open",
    assignee: req.user.name || "Current user",
    developer: req.user.email,
    exploitProbability: finding.riskScore || 60,
    businessImpact: finding.riskScore || 60,
    internetExposure: false,
    createdAt: new Date().toISOString()
  }));
  appendScanFindings(
    {
      id: repositoryId,
      name: "Dependency Manifest Scan",
      provider: "OSV",
      language: result.dependencies?.[0]?.ecosystem || "manifest",
      lastScan: new Date().toISOString(),
      score: scoreFromFindings(findings),
      status: findings.length ? "open" : "clean",
      filesScanned: 1,
      findingCount: findings.length
    },
    findings
  );
  res.json({ ...result, persisted: true });
});

app.get("/api/repositories", requireAuth, (_req, res) => {
  res.json({ repositories });
});

app.get("/api/repositories/:id", requireAuth, (req, res) => {
  const repo = repositories.find((item) => item.id === req.params.id);
  if (!repo) return res.status(404).json({ error: "Repository not found" });
  res.json({
    repository: repo,
    files: vulnerabilities.filter((item) => item.repositoryId === repo.id).map((item) => ({ path: item.file, severity: item.severity, line: item.line })),
    contributors: Object.entries(vulnerabilities.filter((item) => item.repositoryId === repo.id).reduce((acc, item) => ({ ...acc, [item.developer]: (acc[item.developer] || 0) + 1 }), {})).map(([developer, count]) => ({ developer, count }))
  });
});

app.get("/api/vulnerabilities", requireAuth, (req, res) => {
  let rows = [...vulnerabilities];
  for (const key of ["severity", "language", "repository", "status"]) {
    if (req.query[key]) rows = rows.filter((item) => String(item[key]).toLowerCase() === String(req.query[key]).toLowerCase());
  }
  rows = rows.map((item) => ({
    ...item,
    priority: Math.round((item.exploitProbability * 0.35) + (item.businessImpact * 0.35) + (item.internetExposure ? 20 : 5)),
    actionSummary: `${item.severity} ${item.type} in ${item.repository} can affect ${item.internetExposure ? "internet-facing" : "internal"} systems`
  })).sort((a, b) => b.priority - a.priority);
  res.json({ vulnerabilities: rows });
});

app.post("/api/vulnerabilities/bulk", requireAuth, (req, res) => {
  const { ids = [], status = "fixed", assignee } = req.body || {};
  for (const item of vulnerabilities) {
    if (ids.includes(item.id)) {
      item.status = status;
      if (status === "fixed") item.fixedAt = new Date().toISOString();
      if (assignee) item.assignee = assignee;
    }
  }
  res.json({ updated: ids.length });
});

app.post("/api/remediation/apply", requireAuth, (req, res) => {
  res.status(501).json({
    error: "Real PR creation requires a configured Git provider write token and repository branch target. The scanner findings are real; automatic patch PRs are disabled until those credentials are supplied."
  });
});

app.get("/api/compliance/:standard", requireAuth, (req, res) => {
  const result = complianceScore(req.params.standard);
  res.json({
    standard: req.params.standard.toUpperCase(),
    score: result.score,
    passed: result.passed,
    failed: result.failed,
    violations: result.violations.map((item) => `${item.type} in ${item.repository}/${item.file}:${item.line}`)
  });
});

app.get("/api/compliance", requireAuth, (_req, res) => {
  res.json({ standards: {} });
});

app.get("/api/threats/feed", requireAuth, async (_req, res) => {
  try {
    const response = await fetch("https://services.nvd.nist.gov/rest/json/cves/2.0?cvssV3Severity=CRITICAL&pubStartDate=2026-05-01T00:00:00.000&pubEndDate=2026-05-19T23:59:59.999");
    if (response.ok) {
      const data = await response.json();
      const live = (data.vulnerabilities || []).slice(0, 10).map((item) => ({ id: item.cve.id, severity: "critical", summary: item.cve.descriptions?.[0]?.value || "NVD CVE", published: item.cve.published, source: "NVD" }));
      return res.json({ feed: live });
    }
  } catch (_error) {
  }
  res.json({ feed: [] });
});

app.post("/api/assistant/chat", requireAuth, async (req, res) => {
  const answer = await assistantAnswer(req.body?.messages || [], vulnerabilities);
  if (req.query.stream === "1") {
    res.setHeader("Content-Type", "text/event-stream");
    for (const token of answer.split(" ")) res.write(`data: ${token} \n\n`);
    return res.end("data: [DONE]\n\n");
  }
  res.json({ answer });
});

app.post("/api/predict", requireAuth, async (req, res) => {
  res.json(await predictRisk(req.body?.code || "", req.body?.repository || "ad-hoc snippet"));
});

app.post("/api/webhook/scan", (req, res) => {
  res.status(202).json(createJob("webhook-scan", req.body || {}));
});

app.listen(port, () => {
  console.log(`FixForge AI server running on http://localhost:${port}`);
});
