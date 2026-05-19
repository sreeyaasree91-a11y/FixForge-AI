const crypto = require("crypto");

const repositories = [];
const vulnerabilities = [];
const scanActivity = [];
const jobs = new Map();

function scoreFromFindings(findings) {
  const penalty = findings.reduce((sum, item) => sum + ({ critical: 22, high: 15, medium: 9, low: 4 }[item.severity] || 3), 0);
  return Math.max(0, 100 - penalty);
}

function addActivity(message) {
  scanActivity.unshift({ id: crypto.randomUUID(), message, at: new Date().toISOString() });
  scanActivity.splice(25);
}

function upsertRepository(repo) {
  const existing = repositories.find((item) => item.id === repo.id);
  if (existing) {
    Object.assign(existing, repo);
    return existing;
  }
  repositories.unshift(repo);
  return repo;
}

function replaceRepoVulnerabilities(repositoryId, findings) {
  for (let index = vulnerabilities.length - 1; index >= 0; index -= 1) {
    if (vulnerabilities[index].repositoryId === repositoryId) {
      vulnerabilities.splice(index, 1);
    }
  }
  vulnerabilities.unshift(...findings);
}

function appendScanFindings(repository, findings) {
  upsertRepository(repository);
  replaceRepoVulnerabilities(repository.id, findings);
  addActivity(`${repository.name} scanned: ${findings.length} findings`);
}

function complianceScore(standard) {
  const open = vulnerabilities.filter((item) => item.status === "open");
  const mapped = {
    owasp: open.filter((item) => ["SQL Injection", "XSS", "Auth flaws", "Insecure API calls"].includes(item.type)),
    gdpr: open.filter((item) => /password|credential|secret|pii/i.test(item.type + item.explanation)),
    "pci-dss": open.filter((item) => item.severity === "critical" || /sql|credential|secret/i.test(item.type)),
    "iso-27001": open,
    "soc-2": open.filter((item) => item.severity === "critical" || item.severity === "high")
  };
  const violations = mapped[standard] || mapped.owasp;
  const total = vulnerabilities.length || 0;
  return {
    score: total ? Math.max(0, Math.round(100 - (violations.length / total) * 100)) : 100,
    passed: Math.max(0, total - violations.length),
    failed: violations.length,
    violations
  };
}

function meanTimeToRepairHours() {
  const fixed = vulnerabilities.filter((item) => item.status === "fixed" && item.fixedAt);
  if (!fixed.length) return null;
  const hours = fixed.reduce((sum, item) => {
    return sum + Math.max(0, new Date(item.fixedAt).getTime() - new Date(item.createdAt).getTime()) / 36e5;
  }, 0) / fixed.length;
  return Math.round(hours * 10) / 10;
}

function createJob(type, payload) {
  const id = crypto.randomUUID();
  const job = { id, type, payload, status: "queued", progress: 0, createdAt: new Date().toISOString(), result: null };
  jobs.set(id, job);
  setTimeout(() => {
    job.status = "completed";
    job.progress = 100;
    job.result = { message: "Webhook received. Configure a worker to scan the pushed repository payload." };
    addActivity(`Webhook job ${id.slice(0, 8)} received`);
  }, 800);
  return job;
}

module.exports = {
  addActivity,
  appendScanFindings,
  complianceScore,
  createJob,
  jobs,
  meanTimeToRepairHours,
  repositories,
  replaceRepoVulnerabilities,
  scanActivity,
  scoreFromFindings,
  upsertRepository,
  vulnerabilities
};
