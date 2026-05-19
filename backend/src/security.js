const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFile } = require("child_process");
const { promisify } = require("util");
const { extractImports, normalizeVersion, safeJsonParse } = require("./utils");

const execFileAsync = promisify(execFile);

const LIVE_RULES = {
  javascript: [
    {
      severity: "high",
      pattern: /\beval\s*\(/g,
      message: "Avoid eval(). It can execute untrusted input.",
      suggestion: "Use JSON.parse, safer parsing, or explicit logic instead."
    },
    {
      severity: "high",
      pattern: /child_process|exec\s*\(/g,
      message: "Shell execution can introduce command injection.",
      suggestion: "Validate input and prefer execFile/spawn with fixed arguments."
    },
    {
      severity: "medium",
      pattern: /\.innerHTML\s*=/g,
      message: "Direct innerHTML assignment can lead to XSS.",
      suggestion: "Use textContent or sanitize untrusted HTML."
    }
  ],
  python: [
    {
      severity: "high",
      pattern: /\beval\s*\(/g,
      message: "Avoid eval() in Python. It can execute untrusted input.",
      suggestion: "Use ast.literal_eval or explicit parsing where possible."
    },
    {
      severity: "high",
      pattern: /subprocess\.(run|Popen)\(.+shell\s*=\s*True/g,
      message: "shell=True can introduce command injection risks.",
      suggestion: "Pass argument arrays and keep shell=False."
    },
    {
      severity: "medium",
      pattern: /\bpickle\.loads?\s*\(/g,
      message: "Untrusted pickle payloads can execute arbitrary code.",
      suggestion: "Prefer JSON or trusted serialization formats."
    }
  ]
};

async function queryOsvPackages(packages, ecosystem) {
  if (!packages.length) {
    return [];
  }

  const response = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      queries: packages.map((item) => ({
        package: {
          ecosystem,
          name: item.name
        },
        version: item.version || undefined
      }))
    })
  });

  if (!response.ok) {
    throw new Error(`OSV API error (${response.status})`);
  }

  const data = await response.json();
  return (data.results || []).map((result, index) => ({
    package: packages[index].name,
    version: packages[index].version,
    vulns: result.vulns || []
  }));
}

function mapOsvToFinding(item, ecosystem) {
  return (item.vulns || []).map((vuln) => ({
    package: item.package,
    currentVersion: item.version || "unknown",
    severity:
      vuln.severity?.[0]?.score?.startsWith("9") || vuln.severity?.[0]?.score?.startsWith("8")
        ? "critical"
        : vuln.severity?.length
          ? "high"
          : "medium",
    fixedVersion:
      vuln.affected
        ?.flatMap((affected) => affected.ranges || [])
        .flatMap((range) => range.events || [])
        .find((event) => event.fixed)?.fixed || "review-manually",
    source: "osv",
    ecosystem,
    advisory: vuln.id,
    summary: vuln.summary || vuln.details || "Known vulnerability detected via OSV."
  }));
}

function computeMarkers(code, pattern, message, severity, suggestion) {
  const markers = [];
  let match;

  while ((match = pattern.exec(code))) {
    const index = match.index;
    const startLine = code.slice(0, index).split("\n").length;
    const lineStartOffset = code.lastIndexOf("\n", index - 1) + 1;
    const startColumn = index - lineStartOffset + 1;
    const endColumn = startColumn + match[0].length;

    markers.push({
      message,
      severity,
      suggestion,
      startLineNumber: startLine,
      endLineNumber: startLine,
      startColumn,
      endColumn
    });
  }

  return markers;
}

async function analyzeLiveCode(language, code) {
  const rules = LIVE_RULES[language] || [];
  const issues = [];

  for (const rule of rules) {
    issues.push(...computeMarkers(code, new RegExp(rule.pattern), rule.message, rule.severity, rule.suggestion));
  }

  const importedPackages = extractImports(language, code)
    .map((name) => ({ name, version: undefined }))
    .filter((item) => item.name && !item.name.startsWith("."));

  if (importedPackages.length) {
    const ecosystem = language === "python" ? "PyPI" : "npm";
    try {
      const osvResults = await queryOsvPackages(importedPackages, ecosystem);
      for (const result of osvResults) {
        const findings = mapOsvToFinding(result, ecosystem);
        for (const finding of findings) {
          issues.push({
            message: `${finding.package}: ${finding.summary}`,
            severity: finding.severity,
            suggestion: `Upgrade to ${finding.fixedVersion}.`,
            startLineNumber: 1,
            endLineNumber: 1,
            startColumn: 1,
            endColumn: 1
          });
        }
      }
    } catch (_error) {
    }
  }

  return issues;
}

function createTempWorkspace(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function runNpmAudit(packageJsonText) {
  const tempDir = createTempWorkspace("fixforge-node-");
  fs.writeFileSync(path.join(tempDir, "package.json"), packageJsonText, "utf8");

  try {
    await execFileAsync("npm", ["install", "--package-lock-only", "--ignore-scripts"], {
      cwd: tempDir,
      timeout: 120000
    });
    const { stdout } = await execFileAsync("npm", ["audit", "--json"], {
      cwd: tempDir,
      timeout: 120000
    });
    return safeJsonParse(stdout, {});
  } catch (error) {
    return safeJsonParse(error.stdout, {});
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runPipAudit(requirementsText) {
  const tempDir = createTempWorkspace("fixforge-py-");
  const reqPath = path.join(tempDir, "requirements.txt");
  fs.writeFileSync(reqPath, requirementsText, "utf8");

  try {
    const { stdout } = await execFileAsync("pip-audit", ["-r", reqPath, "-f", "json"], {
      cwd: tempDir,
      timeout: 120000
    });
    return safeJsonParse(stdout, []);
  } catch (error) {
    return safeJsonParse(error.stdout, []);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

function parseNodeDependencies(packageJsonText) {
  const packageJson = safeJsonParse(packageJsonText, {});
  const combined = {
    ...(packageJson.dependencies || {}),
    ...(packageJson.devDependencies || {})
  };

  return Object.entries(combined).map(([name, version]) => ({
    name,
    version: normalizeVersion(version)
  }));
}

function parseRequirements(requirementsText) {
  return requirementsText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const [name, version] = line.split("==");
      return {
        name: name.trim(),
        version: normalizeVersion(version)
      };
    })
    .filter((item) => item.name);
}

function dedupeFindings(findings) {
  const seen = new Map();
  for (const finding of findings) {
    const key = `${finding.package}:${finding.advisory}:${finding.fixedVersion}`;
    if (!seen.has(key)) {
      seen.set(key, finding);
    }
  }
  return Array.from(seen.values());
}

async function scanNodeDependencies(packageJsonText) {
  const dependencies = parseNodeDependencies(packageJsonText);
  const npmAudit = await runNpmAudit(packageJsonText);
  const auditVulns = npmAudit.vulnerabilities || {};

  const auditFindings = Object.entries(auditVulns).map(([name, vuln]) => ({
    package: name,
    currentVersion: dependencies.find((item) => item.name === name)?.version || vuln.range || "unknown",
    severity: vuln.severity || "unknown",
    fixedVersion: vuln.fixAvailable?.name === name ? vuln.fixAvailable.version : vuln.fixAvailable?.version || "review-manually",
    source: "npm-audit",
    ecosystem: "npm",
    advisory: vuln.via?.[0]?.source || "npm-audit",
    summary: vuln.via?.[0]?.title || "Known vulnerable dependency."
  }));

  const osvResults = await queryOsvPackages(dependencies, "npm");
  const osvFindings = osvResults.flatMap((item) => mapOsvToFinding(item, "npm"));

  return dedupeFindings([...auditFindings, ...osvFindings]);
}

async function scanPythonDependencies(requirementsText) {
  const dependencies = parseRequirements(requirementsText);
  const pipAudit = await runPipAudit(requirementsText);

  const pipFindings = (Array.isArray(pipAudit) ? pipAudit : []).flatMap((item) =>
    (item.vulns || []).map((vuln) => ({
      package: item.name,
      currentVersion: item.version,
      severity: "high",
      fixedVersion: vuln.fix_versions?.[0] || "review-manually",
      source: "pip-audit",
      ecosystem: "PyPI",
      advisory: vuln.id,
      summary: vuln.description || "Known vulnerable dependency."
    }))
  );

  const osvResults = await queryOsvPackages(dependencies, "PyPI");
  const osvFindings = osvResults.flatMap((item) => mapOsvToFinding(item, "PyPI"));

  return dedupeFindings([...pipFindings, ...osvFindings]);
}

function applyNodeFixes(packageJsonText, findings) {
  const packageJson = safeJsonParse(packageJsonText, {});
  const fixed = JSON.parse(JSON.stringify(packageJson));
  const dependencySections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

  for (const finding of findings) {
    if (!finding.fixedVersion || finding.fixedVersion === "review-manually") {
      continue;
    }

    for (const section of dependencySections) {
      if (fixed[section]?.[finding.package]) {
        fixed[section][finding.package] = `^${finding.fixedVersion}`;
      }
    }
  }

  return `${JSON.stringify(fixed, null, 2)}\n`;
}

function applyPythonFixes(requirementsText, findings) {
  const fixMap = new Map(
    findings
      .filter((finding) => finding.fixedVersion && finding.fixedVersion !== "review-manually")
      .map((finding) => [finding.package.toLowerCase(), finding.fixedVersion])
  );

  return (
    requirementsText
      .split(/\r?\n/)
      .map((line) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("==")) {
          return line;
        }

        const [name] = trimmed.split("==");
        const fixedVersion = fixMap.get(name.trim().toLowerCase());
        return fixedVersion ? `${name.trim()}==${fixedVersion}` : line;
      })
      .join("\n") + "\n"
  );
}

module.exports = {
  analyzeLiveCode,
  applyNodeFixes,
  applyPythonFixes,
  scanNodeDependencies,
  scanPythonDependencies
};
