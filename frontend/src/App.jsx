import { useEffect, useRef, useState } from "react";
import Editor from "@monaco-editor/react";
import { analyzeLiveFix, autoFixRepo, getSession, githubLoginUrl, logout, scanRepo } from "./api";

const SAMPLE_CODE = {
  javascript: `import express from "express";
const app = express();

app.get("/danger", (req, res) => {
  const userInput = req.query.q;
  eval(userInput);
  res.send("<div>" + userInput + "</div>");
});
`,
  python: `import flask
import pickle
import subprocess

def run(user_input):
    payload = pickle.loads(user_input)
    subprocess.run(f"echo {payload}", shell=True)
    return payload
`
};

const severityRank = {
  critical: 8,
  high: 7,
  medium: 5,
  low: 3,
  warning: 2,
  info: 1
};

function StatCard({ title, value, note }) {
  return (
    <div className="stat-card">
      <span>{title}</span>
      <strong>{value}</strong>
      <p>{note}</p>
    </div>
  );
}

function VulnerabilityTable({ title, rows }) {
  return (
    <section className="report-block">
      <div className="report-header">
        <h3>{title}</h3>
        <span>{rows.length} findings</span>
      </div>
      <div className="table-shell">
        <table>
          <thead>
            <tr>
              <th>Package</th>
              <th>Current</th>
              <th>Severity</th>
              <th>Fixed</th>
            </tr>
          </thead>
          <tbody>
            {rows.length ? (
              rows.map((row, index) => (
                <tr key={`${row.package}-${index}`}>
                  <td>{row.package}</td>
                  <td>{row.currentVersion}</td>
                  <td>
                    <span className={`pill pill-${row.severity}`}>{row.severity}</span>
                  </td>
                  <td>{row.fixedVersion}</td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan="4" className="empty">
                  No issues found yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export default function App() {
  const [session, setSession] = useState({ connected: false, user: null });
  const [loadingSession, setLoadingSession] = useState(true);
  const [language, setLanguage] = useState("javascript");
  const [code, setCode] = useState(SAMPLE_CODE.javascript);
  const [liveIssues, setLiveIssues] = useState([]);
  const [repoUrl, setRepoUrl] = useState("");
  const [results, setResults] = useState({ node: [], python: [] });
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [prUrl, setPrUrl] = useState("");
  const editorRef = useRef(null);
  const monacoRef = useRef(null);

  useEffect(() => {
    getSession()
      .then(setSession)
      .catch(() => setSession({ connected: false, user: null }))
      .finally(() => setLoadingSession(false));
  }, []);

  useEffect(() => {
    setCode(SAMPLE_CODE[language]);
  }, [language]);

  useEffect(() => {
    if (!session.connected) {
      setLiveIssues([]);
      return undefined;
    }

    const timer = setTimeout(async () => {
      try {
        const response = await analyzeLiveFix({ language, code });
        setLiveIssues(response.issues || []);
      } catch (issueError) {
        setError(issueError.message);
      }
    }, 500);

    return () => clearTimeout(timer);
  }, [code, language, session.connected]);

  useEffect(() => {
    if (!editorRef.current || !monacoRef.current) {
      return;
    }

    const markers = liveIssues.map((issue) => ({
      ...issue,
      severity:
        issue.severity === "critical" || issue.severity === "high"
          ? monacoRef.current.MarkerSeverity.Error
          : monacoRef.current.MarkerSeverity.Warning
    }));

    monacoRef.current.editor.setModelMarkers(editorRef.current.getModel(), "fixforge", markers);
  }, [liveIssues]);

  const totals = {
    node: results.node.length,
    python: results.python.length,
    highest:
      [...results.node, ...results.python]
        .sort((a, b) => (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0))[0]?.severity || "none"
  };

  async function handleScan() {
    setBusy("scan");
    setError("");
    setPrUrl("");
    try {
      const data = await scanRepo(repoUrl);
      setResults(data);
    } catch (scanError) {
      setError(scanError.message);
    } finally {
      setBusy("");
    }
  }

  async function handleAutoFix() {
    setBusy("fix");
    setError("");
    try {
      const data = await autoFixRepo(repoUrl);
      setResults({ node: data.node || [], python: data.python || [] });
      setPrUrl(data.pullRequestUrl || "");
    } catch (fixError) {
      setError(fixError.message);
    } finally {
      setBusy("");
    }
  }

  async function handleLogout() {
    await logout();
    setSession({ connected: false, user: null });
    setResults({ node: [], python: [] });
    setLiveIssues([]);
  }

  return (
    <div className="app-shell">
      <div className="backdrop" />
      <header className="hero">
        <div>
          <span className="eyebrow">FixForge AI</span>
          <h1>Real-time secure coding and retroactive dependency repair for GitHub projects.</h1>
          <p>
            LiveFix watches code as it is written. RetroFix scans existing repositories, patches vulnerable
            dependencies, and opens a pull request using the signed-in user&apos;s GitHub account.
          </p>
        </div>
        <div className="hero-panel">
          <div className={`status-chip ${session.connected ? "connected" : "disconnected"}`}>
            {loadingSession ? "Checking session..." : session.connected ? "Connected to GitHub" : "Not connected"}
          </div>
          {session.user ? (
            <div className="profile-card">
              <img src={session.user.avatarUrl} alt={session.user.login} />
              <div>
                <strong>{session.user.name || session.user.login}</strong>
                <span>@{session.user.login}</span>
              </div>
            </div>
          ) : null}
          <div className="hero-actions">
            {session.connected ? (
              <button className="ghost" onClick={handleLogout}>
                Disconnect
              </button>
            ) : (
              <a className="primary" href={githubLoginUrl}>
                Login with GitHub
              </a>
            )}
          </div>
        </div>
      </header>

      <section className="stats-grid">
        <StatCard title="GitHub Connection Status" value={session.connected ? "Connected" : "Not Connected"} note="OAuth token stays in the backend session only." />
        <StatCard title="Node Findings" value={totals.node} note="npm audit plus OSV results." />
        <StatCard title="Python Findings" value={totals.python} note="pip-audit plus OSV results." />
        <StatCard title="Highest Severity" value={totals.highest} note="Combined report across both ecosystems." />
      </section>

      <main className="dashboard-grid">
        <section className="panel livefix-panel">
          <div className="panel-header">
            <div>
              <span className="eyebrow">LiveFix Editor</span>
              <h2>Real-time vulnerability detection</h2>
            </div>
            <select value={language} onChange={(event) => setLanguage(event.target.value)}>
              <option value="javascript">JavaScript</option>
              <option value="python">Python</option>
            </select>
          </div>
          <div className="editor-shell">
            <Editor
              height="430px"
              language={language}
              theme="vs-dark"
              value={code}
              onChange={(value) => setCode(value || "")}
              onMount={(editor, monaco) => {
                editorRef.current = editor;
                monacoRef.current = monaco;
              }}
              options={{
                minimap: { enabled: false },
                fontFamily: "IBM Plex Mono, monospace",
                fontSize: 14,
                smoothScrolling: true
              }}
            />
          </div>
          <div className="issue-list">
            {liveIssues.length ? (
              liveIssues.map((issue, index) => (
                <div className="issue-card" key={`${issue.message}-${index}`}>
                  <span className={`pill pill-${issue.severity}`}>{issue.severity}</span>
                  <strong>{issue.message}</strong>
                  <p>{issue.suggestion}</p>
                </div>
              ))
            ) : (
              <div className="empty-state">Sign in and start typing to see live findings here.</div>
            )}
          </div>
        </section>

        <section className="panel retrofix-panel">
          <div className="panel-header">
            <div>
              <span className="eyebrow">RetroFix Panel</span>
              <h2>Scan and patch an existing GitHub repository</h2>
            </div>
          </div>
          <label className="input-label">
            GitHub Repository URL
            <input
              type="url"
              placeholder="https://github.com/owner/repository"
              value={repoUrl}
              onChange={(event) => setRepoUrl(event.target.value)}
            />
          </label>
          <div className="action-row">
            <button className="primary" disabled={!session.connected || !repoUrl || busy === "scan"} onClick={handleScan}>
              {busy === "scan" ? "Scanning..." : "Scan"}
            </button>
            <button className="ghost" disabled={!session.connected || !repoUrl || busy === "fix"} onClick={handleAutoFix}>
              {busy === "fix" ? "Creating PR..." : "Auto Fix"}
            </button>
          </div>
          {error ? <div className="error-banner">{error}</div> : null}
          {prUrl ? (
            <div className="success-banner">
              Pull request created:
              <a href={prUrl} target="_blank" rel="noreferrer">
                {prUrl}
              </a>
            </div>
          ) : null}
          <div className="report-shell">
            <div className="report-header">
              <h3>Vulnerability Report</h3>
              <span>API shape: {`{ node: [...], python: [...] }`}</span>
            </div>
            <VulnerabilityTable title="NODE.JS DEPENDENCIES" rows={results.node} />
            <VulnerabilityTable title="PYTHON DEPENDENCIES" rows={results.python} />
          </div>
        </section>
      </main>
    </div>
  );
}

