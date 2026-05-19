const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");
const cors = require("cors");
const session = require("express-session");
const dotenv = require("dotenv");
const db = require("./db");
const {
  createPullRequest,
  ensureBranch,
  getAuthenticatedUser,
  getDefaultBranch,
  getFile,
  getRepoTree,
  updateFile
} = require("./github");
const {
  analyzeLiveCode,
  applyNodeFixes,
  applyPythonFixes,
  scanNodeDependencies,
  scanPythonDependencies
} = require("./security");
const { parseRepoUrl } = require("./utils");

dotenv.config({ path: path.join(__dirname, "..", "..", ".env") });

const app = express();
const port = Number(process.env.PORT || 4000);
const frontendUrl = process.env.FRONTEND_URL || "http://localhost:5173";
const sessionSecret = process.env.SESSION_SECRET || "fixforge-dev-secret";

fs.mkdirSync(path.join(__dirname, "..", "tmp"), { recursive: true });

app.use(
  cors({
    origin: frontendUrl,
    credentials: true
  })
);
app.use(express.json({ limit: "2mb" }));
app.use(
  session({
    name: "fixforge.sid",
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      maxAge: 1000 * 60 * 60 * 8
    }
  })
);

function requireAuth(req, res, next) {
  if (!req.session.githubToken) {
    return res.status(401).json({ error: "GitHub authentication required." });
  }
  next();
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

app.get("/api/auth/github", (req, res) => {
  const state = crypto.randomUUID();
  req.session.oauthState = state;
  const params = new URLSearchParams({
    client_id: process.env.GITHUB_CLIENT_ID || "",
    redirect_uri: `http://localhost:${port}/api/auth/github/callback`,
    scope: "repo read:user",
    state
  });
  res.redirect(`https://github.com/login/oauth/authorize?${params.toString()}`);
});

app.get("/api/auth/github/callback", async (req, res) => {
  try {
    const { code, state } = req.query;
    if (!code || !state || state !== req.session.oauthState) {
      return res.redirect(`${frontendUrl}?auth=failed`);
    }

    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        client_id: process.env.GITHUB_CLIENT_ID,
        client_secret: process.env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: `http://localhost:${port}/api/auth/github/callback`
      })
    });

    const tokenData = await tokenResponse.json();
    if (!tokenData.access_token) {
      return res.redirect(`${frontendUrl}?auth=failed`);
    }

    req.session.githubToken = tokenData.access_token;
    delete req.session.oauthState;

    const user = await getAuthenticatedUser(tokenData.access_token);
    req.session.githubUser = {
      login: user.login,
      avatarUrl: user.avatar_url,
      name: user.name
    };

    res.redirect(`${frontendUrl}?auth=success`);
  } catch (_error) {
    res.redirect(`${frontendUrl}?auth=failed`);
  }
});

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

app.get("/api/auth/session", (req, res) => {
  res.json({
    connected: Boolean(req.session.githubToken),
    user: req.session.githubUser || null
  });
});

app.post("/api/livefix/analyze", requireAuth, async (req, res) => {
  try {
    const { code = "", language = "javascript" } = req.body || {};
    const issues = await analyzeLiveCode(language, code);
    res.json({ issues });
  } catch (error) {
    res.status(500).json({ error: error.message || "Failed to analyze code." });
  }
});

async function resolveDependencyFiles(owner, repo, token) {
  const defaultBranch = await getDefaultBranch(owner, repo, token);
  const tree = await getRepoTree(owner, repo, defaultBranch, token);
  const filePaths = tree.map((item) => item.path);

  const packageJsonPath = filePaths.find((item) => item.toLowerCase() === "package.json");
  const requirementsPath = filePaths.find((item) => item.toLowerCase() === "requirements.txt");

  return {
    branch: defaultBranch,
    packageJsonPath,
    requirementsPath
  };
}

async function performRetroScan(owner, repo, token) {
  const files = await resolveDependencyFiles(owner, repo, token);
  const results = {
    node: [],
    python: []
  };

  let packageJsonFile = null;
  let requirementsFile = null;

  if (files.packageJsonPath) {
    packageJsonFile = await getFile(owner, repo, files.packageJsonPath, token, files.branch);
    const content = Buffer.from(packageJsonFile.content, "base64").toString("utf8");
    results.node = await scanNodeDependencies(content);
  }

  if (files.requirementsPath) {
    requirementsFile = await getFile(owner, repo, files.requirementsPath, token, files.branch);
    const content = Buffer.from(requirementsFile.content, "base64").toString("utf8");
    results.python = await scanPythonDependencies(content);
  }

  return {
    branch: files.branch,
    packageJsonPath: files.packageJsonPath,
    requirementsPath: files.requirementsPath,
    packageJsonFile,
    requirementsFile,
    results
  };
}

app.post("/api/retrofix/scan", requireAuth, async (req, res) => {
  try {
    const { repoUrl } = req.body || {};
    const { owner, repo } = parseRepoUrl(repoUrl);
    const scan = await performRetroScan(owner, repo, req.session.githubToken);

    if (!scan.packageJsonPath && !scan.requirementsPath) {
      return res.status(404).json({ error: "No package.json or requirements.txt file found." });
    }

    db.prepare(
      `INSERT INTO scan_logs (repo_url, owner, repo, branch, node_results, python_results, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(
      repoUrl,
      owner,
      repo,
      scan.branch,
      JSON.stringify(scan.results.node),
      JSON.stringify(scan.results.python),
      new Date().toISOString()
    );

    res.json(scan.results);
  } catch (error) {
    res.status(error.message.includes("Invalid") ? 400 : 500).json({ error: error.message || "Scan failed." });
  }
});

app.post("/api/retrofix/autofix", requireAuth, async (req, res) => {
  try {
    const { repoUrl } = req.body || {};
    const { owner, repo } = parseRepoUrl(repoUrl);
    const scan = await performRetroScan(owner, repo, req.session.githubToken);

    if (!scan.packageJsonPath && !scan.requirementsPath) {
      return res.status(404).json({ error: "No package.json or requirements.txt file found." });
    }

    const branchName = await ensureBranch(owner, repo, scan.branch, "fix/security-patch", req.session.githubToken);

    if (scan.packageJsonPath && scan.packageJsonFile) {
      const originalPackageJson = Buffer.from(scan.packageJsonFile.content, "base64").toString("utf8");
      const updatedPackageJson = applyNodeFixes(originalPackageJson, scan.results.node);
      await updateFile(
        owner,
        repo,
        scan.packageJsonPath,
        branchName,
        updatedPackageJson,
        scan.packageJsonFile.sha,
        req.session.githubToken,
        "fix: patch vulnerable Node.js dependencies"
      );
    }

    if (scan.requirementsPath && scan.requirementsFile) {
      const originalRequirements = Buffer.from(scan.requirementsFile.content, "base64").toString("utf8");
      const updatedRequirements = applyPythonFixes(originalRequirements, scan.results.python);
      await updateFile(
        owner,
        repo,
        scan.requirementsPath,
        branchName,
        updatedRequirements,
        scan.requirementsFile.sha,
        req.session.githubToken,
        "fix: patch vulnerable Python dependencies"
      );
    }

    const pr = await createPullRequest(owner, repo, scan.branch, branchName, req.session.githubToken);

    db.prepare(
      `INSERT INTO fix_logs (repo_url, owner, repo, branch_name, pr_url, node_results, python_results, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      repoUrl,
      owner,
      repo,
      branchName,
      pr.html_url,
      JSON.stringify(scan.results.node),
      JSON.stringify(scan.results.python),
      new Date().toISOString()
    );

    res.json({
      node: scan.results.node,
      python: scan.results.python,
      pullRequestUrl: pr.html_url,
      branch: branchName
    });
  } catch (error) {
    res.status(error.message.includes("Invalid") ? 400 : 500).json({ error: error.message || "Auto fix failed." });
  }
});

app.listen(port, () => {
  console.log(`FixForge backend running on http://localhost:${port}`);
});
