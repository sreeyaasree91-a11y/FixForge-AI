import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import Editor from "@monaco-editor/react";
import jsPDF from "jspdf";
import {
  Activity,
  AlertTriangle,
  Bot,
  Boxes,
  Brain,
  CheckCircle2,
  Code2,
  FileCheck2,
  GitBranch,
  LayoutDashboard,
  Lock,
  LogOut,
  Network,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sparkles,
  TerminalSquare,
  UploadCloud,
  Workflow
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import "./styles.css";

const API_BASE = import.meta.env.VITE_API_BASE || "";
const sevColors = { critical: "#E24B4A", high: "#EF9F27", medium: "#F0C060", low: "#378ADD", info: "#58A6FF" };
const nav = [
  ["/", "Dashboard", LayoutDashboard],
  ["/editor", "AI Editor", Code2],
  ["/repositories", "Repositories", GitBranch],
  ["/dependencies", "Dependencies", Boxes],
  ["/vulnerabilities", "Vulnerabilities", ShieldAlert],
  ["/remediation", "Remediation", Sparkles],
  ["/integrations", "CI/CD", Workflow],
  ["/analytics", "Analytics", Activity],
  ["/compliance", "Compliance", FileCheck2],
  ["/threats", "Threat Intel", Network],
  ["/assistant", "Assistant", Bot],
  ["/predict", "Predict", Brain]
];

const launchCards = [
  {
    href: "/",
    title: "Dashboard",
    text: "Security score, live scan activity, severity mix, compliance, and executive risk posture.",
    icon: LayoutDashboard,
    accent: "#378ADD"
  },
  {
    href: "/analytics",
    title: "Analytics",
    text: "Repository heatmap, language breakdowns, attack surface, and vulnerability type charts.",
    icon: Activity,
    accent: "#58A6FF"
  },
  {
    href: "/editor",
    title: "Live Code Scan",
    text: "Paste code into Monaco and detect SQL injection, XSS, secrets, command injection, and auth flaws.",
    icon: Code2,
    accent: "#F0C060"
  },
  {
    href: "/repositories",
    title: "GitHub / Local Repo Scan",
    text: "Scan a public GitHub repository URL or a local project folder and feed findings into the platform.",
    icon: GitBranch,
    accent: "#EF9F27"
  },
  {
    href: "/dependencies",
    title: "Dependency Scan",
    text: "Analyze package manifests with OSV intelligence and track real dependency CVEs.",
    icon: Boxes,
    accent: "#E24B4A"
  },
  {
    href: "/assistant",
    title: "Security Assistant",
    text: "Ask secure coding and DevSecOps questions with context from your actual scan results.",
    icon: Bot,
    accent: "#7C3AED"
  }
];

async function api(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data;
}

function DemoBadge() {
  return <span className="rounded-full border border-emerald-500/50 bg-emerald-500/10 px-2 py-1 text-xs text-emerald-200">Real data only</span>;
}

function Severity({ value }) {
  return <span className="rounded-full px-2 py-1 text-xs font-semibold capitalize" style={{ color: sevColors[value] || "#fff", background: `${sevColors[value] || "#fff"}22` }}>{value}</span>;
}

function Shell({ user, onLogout, children }) {
  const location = useLocation();
  return (
    <div className="min-h-screen bg-github-bg text-slate-100">
      <aside className="fixed inset-y-0 left-0 z-20 hidden w-64 border-r border-github-border bg-github-surface/95 xl:block">
        <div className="flex h-16 items-center gap-3 border-b border-github-border px-5">
          <Shield className="text-severity-info" />
          <div>
            <div className="font-bold">FixForge AI</div>
            <div className="text-xs text-slate-400">DevSecOps Command</div>
          </div>
        </div>
        <nav className="space-y-1 p-3">
          {nav.map(([href, label, Icon]) => (
            <Link key={href} to={href} className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm ${location.pathname === href ? "bg-severity-info/15 text-white" : "text-slate-400 hover:bg-white/5 hover:text-white"}`}>
              <Icon size={17} /> {label}
            </Link>
          ))}
        </nav>
      </aside>
      <main className="xl:pl-64">
        <header className="sticky top-0 z-10 flex min-h-16 items-center justify-between border-b border-github-border bg-github-bg/90 px-4 backdrop-blur md:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <DemoBadge />
            <span className="text-sm text-slate-400">Free AI mode: Ollama if configured, local analyzer fallback</span>
          </div>
          <div className="flex items-center gap-3">
            <div className="hidden text-right text-sm sm:block">
              <div>{user?.name}</div>
              <div className="text-xs text-slate-400">{user?.role}</div>
            </div>
            <button onClick={onLogout} className="icon-btn" title="Log out"><LogOut size={17} /></button>
          </div>
        </header>
        <div className="border-b border-github-border bg-github-surface/50 px-4 py-3 xl:hidden">
          <div className="flex gap-2 overflow-x-auto pb-1">
            {nav.map(([href, label, Icon]) => (
              <Link key={href} to={href} className={`inline-flex shrink-0 items-center gap-2 rounded-md border px-3 py-2 text-sm ${location.pathname === href ? "border-severity-info bg-severity-info/15 text-white" : "border-github-border bg-white/5 text-slate-300"}`}>
                <Icon size={15} /> {label}
              </Link>
            ))}
          </div>
        </div>
        <div className="p-4 md:p-8">{children}</div>
      </main>
    </div>
  );
}

function Login({ onAuth }) {
  const [mode, setMode] = useState("login");
  const [form, setForm] = useState({ email: "", password: "", name: "", role: "Developer" });
  const [error, setError] = useState("");
  async function submit(event) {
    event.preventDefault();
    setError("");
    try {
      const data = await api(`/api/auth/${mode}`, { method: "POST", body: JSON.stringify(form) });
      onAuth(data.user);
    } catch (err) {
      setError(err.message);
    }
  }
  return (
    <div className="min-h-screen bg-github-bg p-4 text-slate-100">
      <div className="mx-auto grid min-h-screen max-w-6xl items-center gap-8 lg:grid-cols-[1.1fr_0.9fr]">
        <section>
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-severity-info/40 bg-severity-info/10 px-3 py-1 text-sm text-blue-200">
            <Shield size={16} /> FixForge AI access portal
          </div>
          <h1 className="max-w-3xl text-4xl font-bold md:text-6xl">Secure code, repositories, and dependencies from one command center.</h1>
          <p className="mt-5 max-w-2xl text-lg leading-8 text-slate-400">
            Register as a developer or security engineer, then run live scans, check GitHub or local repositories, review analytics, and manage real vulnerabilities.
          </p>
          <div className="mt-6 grid gap-3 sm:grid-cols-3">
            {["Live code scanner", "Repository checking", "Real analytics"].map((item) => (
              <div key={item} className="rounded-lg border border-github-border bg-github-surface p-4 text-sm text-slate-300">
                <CheckCircle2 className="mb-3 text-emerald-400" size={18} /> {item}
              </div>
            ))}
          </div>
        </section>
        <form onSubmit={submit} className="w-full rounded-lg border border-github-border bg-github-surface p-6 shadow-2xl">
          <div className="mb-5 flex rounded-md border border-github-border bg-[#0D1117] p-1">
            <button type="button" className={`flex-1 rounded px-3 py-2 text-sm ${mode === "login" ? "bg-severity-info text-white" : "text-slate-400"}`} onClick={() => setMode("login")}>Login</button>
            <button type="button" className={`flex-1 rounded px-3 py-2 text-sm ${mode === "register" ? "bg-severity-info text-white" : "text-slate-400"}`} onClick={() => setMode("register")}>Register</button>
          </div>
          <div className="mb-6">
            <h2 className="text-2xl font-bold">{mode === "login" ? "Welcome back" : "Create your account"}</h2>
            <p className="mt-1 text-sm text-slate-400">{mode === "login" ? "Sign in to access FixForge AI." : "New users can register and start scanning immediately."}</p>
          </div>
          {mode === "register" && <input className="field mb-3" placeholder="Full name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />}
          <input className="field mb-3" placeholder="Email address" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
          <input className="field mb-3" type="password" placeholder="Password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
          {mode === "register" && (
            <select className="field mb-4" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              <option>Developer</option>
              <option>Security Engineer</option>
            </select>
          )}
          {error && <div className="mb-3 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
          <button className="primary-btn w-full">{mode === "login" ? "Login to platform" : "Register and enter"}</button>
          <div className="mt-4 rounded-md border border-github-border bg-black/20 p-3 text-xs text-slate-400">
            Admin access remains available with <span className="text-slate-200">admin@fixforge.ai</span> / <span className="text-slate-200">password123</span>.
          </div>
        </form>
      </div>
    </div>
  );
}

function Card({ title, value, icon: Icon, children }) {
  return <section className="panel"><div className="mb-3 flex items-center justify-between"><span className="text-sm text-slate-400">{title}</span>{Icon && <Icon size={18} className="text-severity-info" />}</div><div className="text-3xl font-bold">{value}</div>{children}</section>;
}

function Launchpad() {
  return (
    <section className="mb-6 overflow-hidden rounded-lg border border-github-border bg-github-surface shadow-2xl shadow-black/30">
      <div className="border-b border-github-border bg-[#0D1117] p-5 md:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="mb-2 inline-flex items-center gap-2 rounded-full border border-severity-info/40 bg-severity-info/10 px-3 py-1 text-xs text-blue-200">
              <Sparkles size={14} /> Real-time DevSecOps workspace
            </div>
            <h1 className="text-3xl font-bold md:text-4xl">FixForge AI Security Command Center</h1>
            <p className="mt-2 max-w-3xl text-slate-400">
              Run live code scans, check GitHub or local repositories, inspect analytics, and manage vulnerabilities from one place. Every chart below is powered by scans you run.
            </p>
          </div>
          <Link to="/repositories" className="primary-btn">
            <GitBranch size={16} /> Start repo scan
          </Link>
        </div>
      </div>
      <div className="grid gap-3 p-4 md:grid-cols-2 md:p-5 xl:grid-cols-3">
        {launchCards.map(({ href, title, text, icon: Icon, accent }) => (
          <Link key={href + title} to={href} className="group rounded-lg border border-github-border bg-white/[0.03] p-4 transition hover:-translate-y-0.5 hover:border-white/20 hover:bg-white/[0.06]">
            <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-md" style={{ background: `${accent}22`, color: accent }}>
              <Icon size={21} />
            </div>
            <div className="font-semibold text-white">{title}</div>
            <p className="mt-2 text-sm leading-6 text-slate-400">{text}</p>
            <div className="mt-4 text-sm text-blue-300">Open module</div>
          </Link>
        ))}
      </div>
    </section>
  );
}

function Dashboard() {
  const [metrics, setMetrics] = useState(null);
  useEffect(() => {
    let active = true;
    const load = () => api("/api/dashboard/metrics").then((data) => active && setMetrics(data));
    load();
    const timer = setInterval(load, 5000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);
  if (!metrics) return <Skeleton title="Loading security command center" />;
  const vulnData = Object.entries(metrics.counts).map(([name, value]) => ({ name, value }));
  return (
    <Page title="Security Command Center" subtitle="Metrics are generated only from scans you run. No seeded or demo analytics are displayed.">
      <Launchpad />
      <div className="grid gap-4 lg:grid-cols-4">
        <Card title="Organization Security Score" value={`${metrics.securityScore}/100`} icon={Shield}><div className="mt-4 h-2 rounded bg-white/10"><div className="h-2 rounded bg-severity-info transition-all" style={{ width: `${metrics.securityScore}%` }} /></div></Card>
        {Object.entries(metrics.counts).map(([key, value]) => <Card key={key} title={`${key} vulnerabilities`} value={value} icon={AlertTriangle}><Severity value={key} /></Card>)}
      </div>
      <div className="mt-4 grid gap-4 md:grid-cols-3">
        <Card title="Total scans" value={metrics.totalScans} icon={RefreshCw}><p className="mt-2 text-sm text-slate-400">Repositories, editor scans, and dependency manifests scanned this session.</p></Card>
        <Card title="Total findings" value={metrics.totalFindings} icon={ShieldAlert}><p className="mt-2 text-sm text-slate-400">All findings produced by real scanners.</p></Card>
        <Card title="Open findings" value={metrics.openFindings} icon={Activity}><p className="mt-2 text-sm text-slate-400">Current unresolved security workload.</p></Card>
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <section className="panel xl:col-span-2"><PanelTitle title="Scan trend" />{metrics.trend.length ? <Chart><LineChart data={metrics.trend}><CartesianGrid stroke="#30363D" /><XAxis dataKey="day" stroke="#8B949E" /><YAxis stroke="#8B949E" /><Tooltip contentStyle={{ background: "#161B22", border: "1px solid #30363D" }} /><Line dataKey="critical" stroke={sevColors.critical} /><Line dataKey="high" stroke={sevColors.high} /><Line dataKey="medium" stroke={sevColors.medium} /></LineChart></Chart> : <Empty text="Run a repository or code scan to populate trend data." />}</section>
        <section className="panel"><PanelTitle title="Severity mix" />{vulnData.some((item) => item.value) ? <Chart><PieChart><Pie data={vulnData} dataKey="value" nameKey="name" innerRadius={60}>{vulnData.map((item) => <Cell key={item.name} fill={sevColors[item.name]} />)}</Pie><Tooltip contentStyle={{ background: "#161B22", border: "1px solid #30363D" }} /></PieChart></Chart> : <Empty text="No vulnerabilities found yet." />}</section>
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <section className="panel"><PanelTitle title="Recent scan activity" />{metrics.activity.length ? metrics.activity.map((item) => <FeedItem key={item.id} text={item.message} at={item.at} />) : <Empty text="No scan activity yet." />}</section>
        <section className="panel"><PanelTitle title="Scanned repositories" />{metrics.topRepositories.length ? metrics.topRepositories.map((repo) => <div key={repo.id} className="row"><span>{repo.name}</span><span className="text-severity-high">{repo.score}</span></div>) : <Empty text="Scan a public GitHub repo or local folder first." />}</section>
        <section className="panel"><PanelTitle title="Compliance and MTTR" /><div className="text-4xl font-bold">{metrics.mttrHours ?? "N/A"}</div><p className="mb-4 text-sm text-slate-400">MTTR is calculated after findings are marked fixed.</p>{Object.entries(metrics.complianceScores).map(([k, v]) => <div className="row" key={k}><span>{k}</span><span>{v}%</span></div>)}</section>
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <section className="panel"><PanelTitle title="Top vulnerability types" />{metrics.topTypes?.length ? <DataTable headers={["Type", "Open findings"]} rows={metrics.topTypes.map((item) => [item.type, item.count])} /> : <Empty text="Run scans to identify top vulnerability types." />}</section>
        <section className="panel"><PanelTitle title="Language-wise breakdown" />{metrics.languageBreakdown?.length ? <Chart><BarChart data={metrics.languageBreakdown}><XAxis dataKey="language" stroke="#8B949E" /><YAxis stroke="#8B949E" /><Tooltip contentStyle={{ background: "#161B22", border: "1px solid #30363D" }} /><Bar dataKey="count" fill={sevColors.info} /></BarChart></Chart> : <Empty text="No scanned language data yet." />}</section>
      </div>
    </Page>
  );
}

const sampleCode = `const express = require("express");
const app = express();
app.get("/user", async (req, res) => {
  const sql = "select * from users where id = " + req.query.id;
  const rows = await db.query(sql);
  res.send("<h1>" + req.query.name + "</h1>");
});
const apiKey = "sk_live_not_a_real_secret_12345";`;

function CodeEditor() {
  const [language, setLanguage] = useState("javascript");
  const [code, setCode] = useState(sampleCode);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  async function scan() {
    setBusy(true);
    try { setResult(await api("/api/scan/code", { method: "POST", body: JSON.stringify({ code, language }) })); } finally { setBusy(false); }
  }
  return (
    <Page title="AI Secure Code Editor" subtitle="Scan source code with a free local AI path plus deterministic security rules.">
      <div className="grid gap-4 xl:grid-cols-[1fr_420px]">
        <section className="panel overflow-hidden">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <select className="field max-w-xs" value={language} onChange={(e) => setLanguage(e.target.value)}>{["python", "javascript", "typescript", "java", "cpp", "go", "rust"].map((item) => <option key={item}>{item}</option>)}</select>
            <button className="primary-btn" onClick={scan} disabled={busy}><Play size={16} /> {busy ? "Scanning" : "Scan Code"}</button>
          </div>
          <Editor height="620px" theme="vs-dark" language={language === "cpp" ? "cpp" : language} value={code} onChange={(v) => setCode(v || "")} options={{ minimap: { enabled: false }, fontSize: 14 }} />
        </section>
        <section className="panel">
          <PanelTitle title="Findings and secure fixes" />
          <div className="mb-4 rounded-md border border-github-border bg-black/20 p-4"><div className="text-sm text-slate-400">Secure coding score</div><div className="text-4xl font-bold">{result?.score ?? "--"}</div></div>
          <div className="space-y-3">{(result?.vulnerabilities || []).map((vuln) => <Finding key={vuln.id} vuln={vuln} />)}{result && !result.vulnerabilities?.length && <Empty text="No obvious vulnerabilities detected." />}</div>
        </section>
      </div>
    </Page>
  );
}

function Repositories() {
  const [repos, setRepos] = useState([]);
  const [form, setForm] = useState({ repoUrl: "", localPath: "C:\\fixforge2" });
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function loadRepos() { const data = await api("/api/repositories"); setRepos(data.repositories); }
  useEffect(() => { loadRepos(); }, []);
  async function scan(payload) {
    setBusy(true);
    setError("");
    try {
      const data = await api("/api/scan/repo", { method: "POST", body: JSON.stringify(payload) });
      setResult(data);
      await loadRepos();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }
  return <Page title="Repository Scanner" subtitle="Real scanning alternatives: public GitHub URL or a local folder path on the server machine."><section className="panel"><div className="grid gap-3 xl:grid-cols-[1fr_1fr_auto_auto]"><input className="field" placeholder="https://github.com/owner/repo" value={form.repoUrl} onChange={(e) => setForm({ ...form, repoUrl: e.target.value })} /><input className="field" placeholder="C:\\path\\to\\local\\repo" value={form.localPath} onChange={(e) => setForm({ ...form, localPath: e.target.value })} /><button className="primary-btn" disabled={busy || !form.repoUrl} onClick={() => scan({ repoUrl: form.repoUrl })}><RefreshCw size={15} />Scan GitHub</button><button className="ghost-btn" disabled={busy || !form.localPath} onClick={() => scan({ localPath: form.localPath })}>Scan Local</button></div>{error && <div className="mt-4 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-red-200">{error}</div>}{result && <div className="mt-4 rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm">{result.repository.name}: scanned {result.filesScanned} files and found {result.vulnerabilities.length} issues.</div>}</section><section className="panel mt-4"><DataTable headers={["Repository", "Provider", "Language", "Files", "Findings", "Score", "Status"]} rows={repos.map((repo) => [repo.name, repo.provider, repo.language, repo.filesScanned, repo.findingCount, repo.score, repo.status])} /></section></Page>;
}

function Dependencies() {
  const [manifest, setManifest] = useState('{"dependencies":{"express":"4.17.1","lodash":"4.17.19"}}');
  const [result, setResult] = useState(null);
  async function scan() { setResult(await api("/api/scan/dependencies", { method: "POST", body: JSON.stringify({ manifest }) })); }
  return <Page title="Dependency Scanner" subtitle="Parse package manifests and check free OSV vulnerability intelligence."><div className="grid gap-4 xl:grid-cols-2"><section className="panel"><textarea className="field min-h-96 font-mono" value={manifest} onChange={(e) => setManifest(e.target.value)} /><button className="primary-btn mt-4" onClick={scan}><UploadCloud size={16} />Analyze manifest</button></section><section className="panel"><PanelTitle title="Dependency risk" /><DataTable headers={["Package", "CVE/GHSA", "Severity", "Safe version", "Risk"]} rows={(result?.findings || []).map((f) => [f.package, f.id, <Severity value={f.severity} />, f.safeVersion, f.riskScore])} />{result && !result.findings.length && <Empty text="No advisories found for the submitted manifest." />}</section></div></Page>;
}

function Vulnerabilities() {
  const [rows, setRows] = useState([]);
  const [filter, setFilter] = useState("");
  useEffect(() => { api(`/api/vulnerabilities${filter ? `?severity=${filter}` : ""}`).then((data) => setRows(data.vulnerabilities)); }, [filter]);
  return <Page title="AI Vulnerability Prioritization" subtitle="Actionable ranked vulnerability queue across repositories."><div className="mb-4 flex gap-2">{["", "critical", "high", "medium", "low"].map((s) => <button key={s || "all"} className="ghost-btn" onClick={() => setFilter(s)}>{s || "all"}</button>)}</div><section className="panel"><DataTable headers={["Priority", "Finding", "Repo", "Severity", "Owner", "Status"]} rows={rows.map((v) => [v.priority, v.actionSummary, v.repository, <Severity value={v.severity} />, v.assignee, v.status])} /></section></Page>;
}

function Remediation() {
  const [rows, setRows] = useState([]);
  const [pr, setPr] = useState("");
  useEffect(() => { api("/api/vulnerabilities?status=open").then((data) => setRows(data.vulnerabilities.slice(0, 8))); }, []);
  async function apply(v) { try { const data = await api("/api/remediation/apply", { method: "POST", body: JSON.stringify(v) }); setPr(data.pullRequestUrl); } catch (err) { setPr(err.message); } }
  return <Page title="Auto Remediation" subtitle="Shows real scan findings. PR creation is disabled until you configure a write token and branch target.">{pr && <div className="mb-4 rounded-md border border-yellow-500/40 bg-yellow-500/10 p-3 text-yellow-100">{pr}</div>}<div className="grid gap-4">{rows.map((v) => <section className="panel" key={v.id}><div className="flex flex-wrap items-center justify-between gap-3"><div><Severity value={v.severity} /> <span className="ml-2 font-semibold">{v.type}</span><p className="mt-2 text-sm text-slate-400">{v.explanation}</p></div><button className="primary-btn" onClick={() => apply(v)}>Prepare PR</button></div><pre className="mt-4 overflow-auto rounded-md bg-black/30 p-4 text-sm"><code>{`- ${v.file}:${v.line}\n+ ${v.fix}`}</code></pre></section>)}{!rows.length && <Empty text="No open scan findings yet." />}</div></Page>;
}

function Integrations() {
  const cards = ["GitHub Actions", "GitLab CI", "Jenkins", "Docker", "Kubernetes"];
  return <Page title="CI/CD Integration" subtitle="Webhook-driven scan entry points. No pipeline history is shown until webhooks post real events."><div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{cards.map((name) => <section className="panel" key={name}><Workflow className="mb-4 text-severity-info" /><h3 className="font-semibold">{name}</h3><p className="my-3 text-sm text-slate-400">POST push events to <code>/api/webhook/scan</code>. Connect your pipeline payload to the repository scanner worker.</p><span className="text-sm text-emerald-300">Endpoint available</span></section>)}</div><section className="panel mt-4"><PanelTitle title="Recent pipeline scans" /><Empty text="No real webhook events received yet." /></section></Page>;
}

function Analytics() {
  const [rows, setRows] = useState([]);
  useEffect(() => {
    let active = true;
    const load = () => api("/api/vulnerabilities").then((data) => active && setRows(data.vulnerabilities));
    load();
    const timer = setInterval(load, 5000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);
  const data = Object.values(rows.reduce((acc, item) => {
    acc[item.repository] ||= { name: item.repository, critical: 0, high: 0, medium: 0, low: 0 };
    acc[item.repository][item.severity] += 1;
    return acc;
  }, {}));
  const languageData = Object.values(rows.reduce((acc, item) => {
    const key = item.language || "unknown";
    acc[key] ||= { language: key, count: 0 };
    acc[key].count += 1;
    return acc;
  }, {}));
  const typeData = Object.values(rows.reduce((acc, item) => {
    acc[item.type] ||= { type: item.type, count: 0 };
    acc[item.type].count += 1;
    return acc;
  }, {})).sort((a, b) => b.count - a.count);
  const developerData = Object.values(rows.reduce((acc, item) => {
    const key = item.developer || "Unknown";
    acc[key] ||= { developer: key, introduced: 0 };
    acc[key].introduced += 1;
    return acc;
  }, {})).sort((a, b) => a.introduced - b.introduced);
  const attackSurface = Object.values(rows.reduce((acc, item) => {
    const key = item.internetExposure ? "Internet-facing" : "Internal/local";
    acc[key] ||= { name: key, value: 0 };
    acc[key].value += 1;
    return acc;
  }, {}));
  return <Page title="Security Analytics" subtitle="Charts are generated only from real scan findings."><div className="grid gap-4 xl:grid-cols-2"><section className="panel"><PanelTitle title="Vulnerability heatmap by repository" />{data.length ? <Chart><BarChart data={data}><XAxis dataKey="name" stroke="#8B949E" /><YAxis stroke="#8B949E" /><Tooltip contentStyle={{ background: "#161B22", border: "1px solid #30363D" }} /><Bar dataKey="critical" stackId="a" fill={sevColors.critical} /><Bar dataKey="high" stackId="a" fill={sevColors.high} /><Bar dataKey="medium" stackId="a" fill={sevColors.medium} /><Bar dataKey="low" stackId="a" fill={sevColors.low} /></BarChart></Chart> : <Empty text="Run a scan to populate analytics." />}</section><section className="panel"><PanelTitle title="Language-wise vulnerability breakdown" />{languageData.length ? <Chart><BarChart data={languageData}><XAxis dataKey="language" stroke="#8B949E" /><YAxis stroke="#8B949E" /><Tooltip contentStyle={{ background: "#161B22", border: "1px solid #30363D" }} /><Bar dataKey="count" fill={sevColors.info} /></BarChart></Chart> : <Empty text="No scanned language data yet." />}</section><section className="panel"><PanelTitle title="Top vulnerability types" />{typeData.length ? <Chart><PieChart><Pie data={typeData} dataKey="count" nameKey="type" innerRadius={55}>{typeData.map((item, index) => <Cell key={item.type} fill={[sevColors.critical, sevColors.high, sevColors.medium, sevColors.low, sevColors.info][index % 5]} />)}</Pie><Tooltip contentStyle={{ background: "#161B22", border: "1px solid #30363D" }} /></PieChart></Chart> : <Empty text="No vulnerability types yet." />}</section><section className="panel"><PanelTitle title="Attack surface visualization" />{attackSurface.length ? <Chart><PieChart><Pie data={attackSurface} dataKey="value" nameKey="name" outerRadius={90}>{attackSurface.map((item) => <Cell key={item.name} fill={item.name === "Internet-facing" ? sevColors.critical : sevColors.info} />)}</Pie><Tooltip contentStyle={{ background: "#161B22", border: "1px solid #30363D" }} /></PieChart></Chart> : <Empty text="Attack surface appears after scans." />}</section></div><section className="panel mt-4"><PanelTitle title="Developer leaderboard" />{developerData.length ? <DataTable headers={["Developer", "Findings introduced"]} rows={developerData.map((item) => [item.developer, item.introduced])} /> : <Empty text="Developer attribution appears when scan sources provide it." />}</section></Page>;
}

function Compliance() {
  const [standard, setStandard] = useState("owasp");
  const [data, setData] = useState(null);
  useEffect(() => { api(`/api/compliance/${standard}`).then(setData); }, [standard]);
  function pdf() { const doc = new jsPDF(); doc.text(`FixForge AI Audit Report - ${data.standard}`, 14, 20); doc.text(`Score: ${data.score}%`, 14, 32); data.violations.forEach((v, i) => doc.text(`- ${v}`, 14, 46 + i * 8)); doc.save("fixforge-audit-report.pdf"); }
  return <Page title="Compliance Engine" subtitle="Audit-ready control mapping for OWASP, GDPR, PCI-DSS, ISO 27001, and SOC 2."><div className="mb-4 flex flex-wrap gap-2">{["owasp", "gdpr", "pci-dss", "iso-27001", "soc-2"].map((s) => <button className="ghost-btn" onClick={() => setStandard(s)} key={s}>{s}</button>)}</div>{data && <section className="panel"><div className="flex items-center justify-between"><div><h3 className="text-xl font-semibold">{data.standard}</h3><div className="mt-3 text-5xl font-bold">{data.score}%</div></div><button className="primary-btn" onClick={pdf}>Generate PDF</button></div><div className="mt-6 grid gap-3">{data.violations.map((v) => <div className="rounded-md border border-github-border bg-black/20 p-3" key={v}>{v}</div>)}</div></section>}</Page>;
}

function Threats() {
  const [feed, setFeed] = useState([]);
  useEffect(() => { api("/api/threats/feed").then((data) => setFeed(data.feed)); }, []);
  return <Page title="Threat Intelligence" subtitle="Live NVD feed when the public API is reachable. No fallback fake CVEs are shown.">{feed.length ? <div className="mb-4 rounded-md border border-red-500/40 bg-red-500/10 p-4 text-red-100"><AlertTriangle className="mb-2" />Critical CVEs returned by NVD.</div> : null}<section className="panel"><DataTable headers={["ID", "Severity", "Summary", "Published", "Source"]} rows={feed.map((cve) => [cve.id, <Severity value={cve.severity} />, cve.summary, cve.published, cve.source])} /></section></Page>;
}

function Assistant() {
  const [messages, setMessages] = useState([{ role: "assistant", content: "Ask me about a vulnerability, secure pattern, or DevSecOps workflow." }]);
  const [input, setInput] = useState("Explain SQL Injection in this platform context");
  async function send(prompt = input) {
    const next = [...messages, { role: "user", content: prompt }];
    setMessages(next);
    setInput("");
    const data = await api("/api/assistant/chat", { method: "POST", body: JSON.stringify({ messages: next }) });
    setMessages([...next, { role: "assistant", content: data.answer }]);
  }
  return <Page title="AI Security Assistant" subtitle="Context-aware security coaching backed by the platform's findings."><section className="panel mx-auto max-w-4xl"><div className="mb-4 flex flex-wrap gap-2">{["Why is this vulnerable?", "How do I secure this API?", "Explain SQL Injection"].map((p) => <button key={p} onClick={() => send(p)} className="ghost-btn">{p}</button>)}</div><div className="h-[520px] space-y-3 overflow-auto rounded-md border border-github-border bg-black/20 p-4">{messages.map((m, i) => <div key={i} className={`max-w-[85%] rounded-md p-3 ${m.role === "user" ? "ml-auto bg-severity-info/20" : "bg-white/5"}`}>{m.content}</div>)}</div><div className="mt-4 flex gap-2"><input className="field" value={input} onChange={(e) => setInput(e.target.value)} /><button className="primary-btn" onClick={() => send()}>Send</button></div></section></Page>;
}

function Predict() {
  const [code, setCode] = useState(sampleCode);
  const [result, setResult] = useState(null);
  async function run() { setResult(await api("/api/predict", { method: "POST", body: JSON.stringify({ code, repository: "selected repository" }) })); }
  return <Page title="Predictive Intelligence" subtitle="Risk is calculated from the submitted code. Historical accuracy is not shown without real historical labels."><div className="grid gap-4 xl:grid-cols-2"><section className="panel"><textarea className="field min-h-96 font-mono" value={code} onChange={(e) => setCode(e.target.value)} /><button className="primary-btn mt-4" onClick={run}>Predict Risk</button></section><section className="panel">{result ? <><div className="text-sm text-slate-400">Risk score</div><div className="text-5xl font-bold">{result.riskScore}</div><p className="my-4 text-slate-300">Exploit likelihood: {result.exploitLikelihood}</p>{result.recommendations.map((r) => <div className="mb-2 rounded-md bg-white/5 p-3" key={r}>{r}</div>)}</> : <Empty text="Run a prediction to see attack surface forecasts." />}</section></div></Page>;
}

function Page({ title, subtitle, children }) {
  return <><div className="mb-6"><h1 className="text-3xl font-bold tracking-normal">{title}</h1><p className="mt-2 max-w-3xl text-slate-400">{subtitle}</p></div>{children}</>;
}
function PanelTitle({ title }) { return <h2 className="mb-4 text-lg font-semibold">{title}</h2>; }
function Chart({ children }) { return <div className="h-80"><ResponsiveContainer width="100%" height="100%">{children}</ResponsiveContainer></div>; }
function FeedItem({ text, at }) { return <div className="flex gap-3 border-b border-github-border py-3 last:border-0"><CheckCircle2 className="mt-1 text-emerald-400" size={16} /><div><div>{text}</div><div className="text-xs text-slate-500">{new Date(at).toLocaleString()}</div></div></div>; }
function Finding({ vuln }) { return <div className="rounded-md border border-github-border bg-black/20 p-3"><div className="flex items-center justify-between"><strong>{vuln.type}</strong><Severity value={vuln.severity} /></div><p className="mt-2 text-sm text-slate-400">Line {vuln.line}: {vuln.explanation}</p><pre className="mt-3 overflow-auto rounded bg-black/30 p-3 text-xs"><code>{`- ${vuln.before}\n+ ${vuln.after}`}</code></pre><p className="mt-2 text-sm text-blue-200">{vuln.fix} Confidence {vuln.confidence}%</p></div>; }
function Empty({ text }) { return <div className="rounded-md border border-dashed border-github-border p-8 text-center text-slate-400">{text}</div>; }
function Skeleton({ title }) { return <div className="panel animate-pulse text-slate-400">{title}</div>; }
function DataTable({ headers, rows }) { return <div className="overflow-auto"><table className="w-full min-w-[720px] text-left text-sm"><thead><tr>{headers.map((h) => <th className="border-b border-github-border p-3 text-slate-400" key={h}>{h}</th>)}</tr></thead><tbody>{rows.map((row, i) => <tr key={i}>{row.map((cell, j) => <td className="border-b border-github-border p-3" key={j}>{cell}</td>)}</tr>)}</tbody></table>{!rows.length && <Empty text="No records found." />}</div>; }

function App() {
  const [user, setUser] = useState(null);
  const [ready, setReady] = useState(false);
  const navigate = useNavigate();
  useEffect(() => { api("/api/auth/session").then((data) => setUser(data.user)).finally(() => setReady(true)); }, []);
  async function logout() { await api("/api/auth/logout", { method: "POST" }); setUser(null); navigate("/"); }
  if (!ready) return <div className="grid min-h-screen place-items-center bg-github-bg text-slate-300">Loading FixForge AI...</div>;
  if (!user) return <Login onAuth={setUser} />;
  return <Shell user={user} onLogout={logout}><Routes><Route path="/" element={<Dashboard />} /><Route path="/editor" element={<CodeEditor />} /><Route path="/repositories" element={<Repositories />} /><Route path="/dependencies" element={<Dependencies />} /><Route path="/vulnerabilities" element={<Vulnerabilities />} /><Route path="/remediation" element={<Remediation />} /><Route path="/integrations" element={<Integrations />} /><Route path="/analytics" element={<Analytics />} /><Route path="/compliance" element={<Compliance />} /><Route path="/threats" element={<Threats />} /><Route path="/assistant" element={<Assistant />} /><Route path="/predict" element={<Predict />} /><Route path="*" element={<Navigate to="/" />} /></Routes></Shell>;
}

createRoot(document.getElementById("root")).render(<BrowserRouter><App /></BrowserRouter>);
