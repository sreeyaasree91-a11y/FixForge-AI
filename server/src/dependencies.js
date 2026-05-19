function parseDependencyFile(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("{")) {
    const json = JSON.parse(trimmed);
    return Object.entries({ ...(json.dependencies || {}), ...(json.devDependencies || {}) }).map(([name, version]) => ({ name, version: String(version).replace(/^[^\d]*/, ""), ecosystem: "npm" }));
  }
  if (/FROM\s+/i.test(trimmed) || /RUN\s+/i.test(trimmed)) {
    return trimmed.split(/\r?\n/).filter((line) => /^FROM\s+/i.test(line)).map((line) => ({ name: line.split(/\s+/)[1], version: "latest", ecosystem: "container" }));
  }
  if (/<project[\s>]/.test(trimmed)) {
    return Array.from(trimmed.matchAll(/<dependency>[\s\S]*?<artifactId>(.*?)<\/artifactId>[\s\S]*?<version>(.*?)<\/version>[\s\S]*?<\/dependency>/g)).map((match) => ({ name: match[1], version: match[2], ecosystem: "Maven" }));
  }
  return trimmed.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#")).map((line) => {
    const [name, version = "unknown"] = line.split(/==|>=|<=|~=|=/);
    return { name: name.trim(), version: version.trim(), ecosystem: "PyPI" };
  });
}

async function queryOsv(dependencies) {
  if (!dependencies.length) return [];
  try {
    const response = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries: dependencies.map((dep) => ({ package: { name: dep.name, ecosystem: dep.ecosystem === "Maven" ? "Maven" : dep.ecosystem === "PyPI" ? "PyPI" : "npm" }, version: dep.version === "latest" ? undefined : dep.version })) })
    });
    if (!response.ok) throw new Error("OSV unavailable");
    const data = await response.json();
    return (data.results || []).flatMap((result, index) => (result.vulns || []).map((vuln) => ({
      id: vuln.id,
      package: dependencies[index].name,
      ecosystem: dependencies[index].ecosystem,
      currentVersion: dependencies[index].version,
      severity: vuln.database_specific?.severity?.toLowerCase() || "medium",
      safeVersion: vuln.affected?.flatMap((a) => a.ranges || []).flatMap((r) => r.events || []).find((e) => e.fixed)?.fixed || "review manually",
      summary: vuln.summary || "Known vulnerability",
      riskScore: vuln.database_specific?.severity === "CRITICAL" ? 95 : 68
    })));
  } catch (_error) {
    return [];
  }
}

function typosquatRisk(name) {
  const popular = ["react", "express", "lodash", "django", "requests", "spring-core"];
  return popular.find((pkg) => Math.abs(pkg.length - name.length) <= 2 && pkg !== name && (name.includes(pkg) || pkg.includes(name))) || null;
}

async function scanDependencies(text) {
  const dependencies = parseDependencyFile(text);
  const osv = await queryOsv(dependencies);
  const typos = dependencies.map((dep) => ({ dep, target: typosquatRisk(dep.name) })).filter((item) => item.target).map((item) => ({
    id: `TYPO-${item.dep.name}`,
    package: item.dep.name,
    ecosystem: item.dep.ecosystem,
    currentVersion: item.dep.version,
    severity: "high",
    safeVersion: `Verify intended package: ${item.target}`,
    summary: `Possible typosquatting against ${item.target}`,
    riskScore: 80
  }));
  return { dependencies, findings: [...osv, ...typos] };
}

module.exports = { parseDependencyFile, scanDependencies };
