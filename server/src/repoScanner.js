const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { scanCode } = require("./ai");
const {
  addActivity,
  replaceRepoVulnerabilities,
  scoreFromFindings,
  upsertRepository
} = require("./data");

const allowedExtensions = new Set([".js", ".jsx", ".ts", ".tsx", ".py", ".java", ".cpp", ".c", ".h", ".go", ".rs"]);
const maxFiles = 80;
const maxBytes = 220_000;

function languageFromPath(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return {
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".py": "python",
    ".java": "java",
    ".cpp": "cpp",
    ".c": "cpp",
    ".h": "cpp",
    ".go": "go",
    ".rs": "rust"
  }[ext] || "text";
}

function parseGithubUrl(repoUrl) {
  const url = new URL(repoUrl);
  if (!/github\.com$/i.test(url.hostname)) {
    throw new Error("Public GitHub scanning currently supports github.com URLs. Use local path scan for non-GitHub repositories.");
  }
  const [owner, repo] = url.pathname.split("/").filter(Boolean);
  if (!owner || !repo) throw new Error("GitHub URL must include owner and repository name.");
  return { owner, repo: repo.replace(/\.git$/i, "") };
}

async function githubRequest(url, token) {
  const response = await fetch(url, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "FixForge-AI",
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    }
  });
  if (!response.ok) {
    const message = await response.text();
    throw new Error(`GitHub request failed (${response.status}): ${message.slice(0, 180)}`);
  }
  return response.json();
}

async function collectGithubFiles(repoUrl, token) {
  const { owner, repo } = parseGithubUrl(repoUrl);
  const repoMeta = await githubRequest(`https://api.github.com/repos/${owner}/${repo}`, token);
  const tree = await githubRequest(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${repoMeta.default_branch}?recursive=1`,
    token
  );
  const files = (tree.tree || [])
    .filter((item) => item.type === "blob")
    .filter((item) => allowedExtensions.has(path.extname(item.path).toLowerCase()))
    .filter((item) => !/node_modules|dist|build|vendor|coverage|\.min\./i.test(item.path))
    .slice(0, maxFiles);

  const contents = [];
  for (const file of files) {
    if (file.size > maxBytes) continue;
    const raw = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${repoMeta.default_branch}/${file.path}`);
    if (raw.ok) {
      contents.push({ path: file.path, content: await raw.text(), language: languageFromPath(file.path) });
    }
  }
  return {
    id: `github:${owner}/${repo}`,
    name: `${owner}/${repo}`,
    provider: "GitHub Public",
    files: contents
  };
}

function walkLocal(dir, root = dir, results = []) {
  if (results.length >= maxFiles) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (results.length >= maxFiles) break;
    const fullPath = path.join(dir, entry.name);
    const relPath = path.relative(root, fullPath);
    if (/node_modules|dist|build|vendor|coverage|\.git/i.test(relPath)) continue;
    if (entry.isDirectory()) {
      walkLocal(fullPath, root, results);
    } else if (entry.isFile() && allowedExtensions.has(path.extname(entry.name).toLowerCase())) {
      const stat = fs.statSync(fullPath);
      if (stat.size <= maxBytes) {
        results.push({ path: relPath, content: fs.readFileSync(fullPath, "utf8"), language: languageFromPath(entry.name) });
      }
    }
  }
  return results;
}

function collectLocalFiles(localPath) {
  const resolved = path.resolve(localPath);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    throw new Error("Local path must be an existing folder on the machine running the server.");
  }
  return {
    id: `local:${resolved.toLowerCase()}`,
    name: path.basename(resolved),
    provider: "Local Folder",
    files: walkLocal(resolved)
  };
}

async function scanRepository({ repoUrl, localPath, token }) {
  const source = localPath ? collectLocalFiles(localPath) : await collectGithubFiles(repoUrl, token);
  const findings = [];

  for (const file of source.files) {
    const result = await scanCode(file.content, file.language);
    for (const finding of result.vulnerabilities || []) {
      findings.push({
        ...finding,
        id: crypto.randomUUID(),
        repositoryId: source.id,
        repository: source.name,
        provider: source.provider,
        language: file.language,
        file: file.path,
        status: "open",
        assignee: "Unassigned",
        developer: "Unknown",
        exploitProbability: finding.severity === "critical" ? 85 : finding.severity === "high" ? 65 : 35,
        businessImpact: finding.severity === "critical" ? 85 : 55,
        internetExposure: source.provider === "GitHub Public",
        createdAt: new Date().toISOString()
      });
    }
  }

  const repo = upsertRepository({
    id: source.id,
    name: source.name,
    provider: source.provider,
    language: source.files[0]?.language || "unknown",
    lastScan: new Date().toISOString(),
    score: scoreFromFindings(findings),
    status: findings.length ? "open" : "clean",
    filesScanned: source.files.length,
    findingCount: findings.length
  });
  replaceRepoVulnerabilities(source.id, findings);
  addActivity(`${repo.name} scanned: ${source.files.length} files, ${findings.length} findings`);

  return { repository: repo, filesScanned: source.files.length, vulnerabilities: findings };
}

module.exports = { scanRepository };
