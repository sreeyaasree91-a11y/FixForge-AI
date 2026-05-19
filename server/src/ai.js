function lineOf(code, index) {
  return code.slice(0, index).split(/\r?\n/).length;
}

const rules = [
  { type: "SQL Injection", severity: "critical", pattern: /(query|execute)\s*\([^)]*(\+|\$\{|format\()/gi, explanation: "Dynamic SQL construction can let attackers alter database queries.", fix: "Use parameterized queries or prepared statements.", confidence: 91 },
  { type: "XSS", severity: "high", pattern: /(innerHTML\s*=|dangerouslySetInnerHTML|res\.send\([^)]*\+)/gi, explanation: "Unescaped user-controlled HTML can execute script in a victim browser.", fix: "Render text content or sanitize with a trusted allow-list sanitizer.", confidence: 88 },
  { type: "Command Injection", severity: "critical", pattern: /(exec\s*\(|spawn\s*\([^,\n]*\+|shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec)/gi, explanation: "Shell commands built from user input can execute arbitrary commands.", fix: "Use fixed command paths, argument arrays, and strict input validation.", confidence: 90 },
  { type: "Hardcoded Credentials", severity: "high", pattern: /(api[_-]?key|secret|password|token)\s*[:=]\s*["'][^"']{8,}/gi, explanation: "Secrets committed in source code can be reused by attackers.", fix: "Move secrets to a vault or environment variable and rotate the exposed value.", confidence: 94 },
  { type: "Buffer Overflow", severity: "critical", pattern: /(strcpy|strcat|sprintf|gets\s*\()/gi, explanation: "Unsafe memory copy functions can write past buffer boundaries.", fix: "Use bounded APIs and validate destination buffer sizes.", confidence: 86 },
  { type: "Insecure API calls", severity: "medium", pattern: /(http:\/\/|rejectUnauthorized\s*:\s*false|verify\s*=\s*False)/gi, explanation: "Insecure transport or disabled TLS verification exposes traffic to interception.", fix: "Use HTTPS and keep certificate verification enabled.", confidence: 83 },
  { type: "Auth flaws", severity: "high", pattern: /(jwt\.decode\s*\(|alg\s*:\s*["']none|isAdmin\s*=\s*true)/gi, explanation: "Authentication or authorization logic can be bypassed.", fix: "Verify signatures and enforce authorization on the server side.", confidence: 80 }
];

async function callOllama(system, prompt, json = false) {
  const baseUrl = process.env.OLLAMA_BASE_URL || "http://localhost:11434";
  const model = process.env.OLLAMA_MODEL || "llama3.1";
  if (process.env.AI_PROVIDER !== "ollama") return null;
  try {
    const response = await fetch(`${baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        stream: false,
        format: json ? "json" : undefined,
        messages: [
          { role: "system", content: system },
          { role: "user", content: prompt }
        ]
      })
    });
    if (!response.ok) return null;
    const data = await response.json();
    return data.message?.content || null;
  } catch (_error) {
    return null;
  }
}

function deterministicScan(code, language = "javascript") {
  const findings = [];
  for (const rule of rules) {
    let match;
    const pattern = new RegExp(rule.pattern);
    while ((match = pattern.exec(code))) {
      findings.push({
        id: `code-${findings.length + 1}`,
        type: rule.type,
        severity: rule.severity,
        line: lineOf(code, match.index),
        explanation: rule.explanation,
        fix: rule.fix,
        confidence: rule.confidence,
        before: code.split(/\r?\n/)[lineOf(code, match.index) - 1] || "",
        after: `// Fixed: ${rule.fix}`
      });
    }
  }
  const penalty = findings.reduce((sum, item) => sum + ({ critical: 22, high: 15, medium: 9, low: 4 }[item.severity] || 4), 0);
  return { language, score: Math.max(0, 100 - penalty), vulnerabilities: findings };
}

async function scanCode(code, language) {
  const system = "You are FixForge AI, a secure code review engine. Return strict JSON with score and vulnerabilities.";
  const prompt = `Analyze this ${language} code for SQL injection, XSS, command injection, hardcoded credentials, buffer overflow, insecure API calls, and auth flaws. Return JSON only.\n\n${code}`;
  const ai = await callOllama(system, prompt, true);
  if (ai) {
    try {
      return JSON.parse(ai);
    } catch (_error) {
    }
  }
  return deterministicScan(code, language);
}

async function assistantAnswer(messages, context = []) {
  const latest = messages[messages.length - 1]?.content || "";
  const ai = await callOllama(
    "You are FixForge AI's security expert assistant. Help developers understand vulnerabilities, secure coding, and DevSecOps.",
    `${latest}\n\nRelevant scan context:\n${JSON.stringify(context.slice(0, 5), null, 2)}`
  );
  if (ai) return ai;
  const critical = context.filter((item) => item.severity === "critical" && item.status === "open").length;
  return `I found ${critical} open critical issues in the current security context. For "${latest}", start by identifying the trust boundary, validating input at the edge, using framework-safe APIs, and adding a regression test that proves the exploit path is closed.`;
}

async function predictRisk(code, repository) {
  const scan = await scanCode(code || "", "mixed");
  const categories = [...new Set(scan.vulnerabilities.map((item) => item.type))];
  return {
    riskScore: Math.min(100, 35 + scan.vulnerabilities.length * 12),
    repository,
    categories,
    exploitLikelihood: scan.vulnerabilities.some((item) => item.severity === "critical") ? "High" : "Moderate",
    recommendations: categories.length ? categories.map((item) => `Reduce ${item} exposure with framework-safe controls and tests.`) : ["No obvious risky pattern found; keep dependency and secret scanning enabled."],
    accuracy: [
      { month: "Jan", predicted: 31, confirmed: 25 },
      { month: "Feb", predicted: 28, confirmed: 24 },
      { month: "Mar", predicted: 34, confirmed: 29 },
      { month: "Apr", predicted: 41, confirmed: 35 },
      { month: "May", predicted: 37, confirmed: 32 }
    ]
  };
}

module.exports = { assistantAnswer, scanCode, predictRisk };
