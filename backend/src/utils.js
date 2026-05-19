function normalizeVersion(value) {
  return String(value || "")
    .trim()
    .replace(/^[\^~<>= ]+/, "");
}

function parseRepoUrl(repoUrl) {
  try {
    const url = new URL(repoUrl);
    if (!/github\.com$/i.test(url.hostname)) {
      throw new Error("Only github.com repository URLs are supported.");
    }

    const parts = url.pathname.split("/").filter(Boolean);
    if (parts.length < 2) {
      throw new Error("Repository URL must include an owner and repository name.");
    }

    return {
      owner: parts[0],
      repo: parts[1].replace(/\.git$/i, "")
    };
  } catch (_error) {
    throw new Error("Invalid GitHub repository URL.");
  }
}

function safeJsonParse(value, fallback) {
  try {
    return JSON.parse(value);
  } catch (_error) {
    return fallback;
  }
}

function extractImports(language, code) {
  const patterns =
    language === "python"
      ? [
          /^\s*import\s+([a-zA-Z0-9_., ]+)/gm,
          /^\s*from\s+([a-zA-Z0-9_.]+)\s+import\s+/gm
        ]
      : [
          /import\s+(?:.+?\s+from\s+)?["']([^"']+)["']/gm,
          /require\(\s*["']([^"']+)["']\s*\)/gm
        ];

  const packages = new Set();

  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(code))) {
      const raw = match[1] || "";
      if (language === "python" && raw.includes(",")) {
        raw
          .split(",")
          .map((part) => part.trim().split(".")[0])
          .filter(Boolean)
          .forEach((item) => packages.add(item));
      } else {
        packages.add(raw.trim().split("/")[0].split(".")[0]);
      }
    }
  }

  return Array.from(packages).filter(Boolean);
}

module.exports = {
  extractImports,
  normalizeVersion,
  parseRepoUrl,
  safeJsonParse
};

