#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"
source .venv/bin/activate

cat > backend/app/main.py <<'PY'
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.auth import router as auth_router
from backend.app.api.projects import router as projects_router
from backend.app.api.policies import router as policies_router
from backend.app.api.contracts import router as contracts_router
from backend.app.api.verifications import router as verifications_router

app = FastAPI(
    title="APIShield",
    description="API security verification and regression prevention platform.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(projects_router)
app.include_router(policies_router)
app.include_router(contracts_router)
app.include_router(verifications_router)


@app.get("/health", tags=["System"])
async def health_check():
    return {
        "status": "healthy",
        "service": "apishield-api",
        "version": "1.0.0",
    }
PY

mkdir -p frontend/src

cat > frontend/package.json <<'JSON'
{
  "name": "apishield-frontend",
  "private": true,
  "version": "1.0.0",
  "type": "module",
  "scripts": {
    "dev": "vite --host 0.0.0.0",
    "build": "tsc -b && vite build",
    "preview": "vite preview --host 0.0.0.0"
  },
  "dependencies": {
    "@vitejs/plugin-react": "^5.0.0",
    "lucide-react": "^0.468.0",
    "react": "^19.0.0",
    "react-dom": "^19.0.0"
  },
  "devDependencies": {
    "@types/react": "^19.0.0",
    "@types/react-dom": "^19.0.0",
    "typescript": "^5.7.0",
    "vite": "^6.0.0"
  }
}
JSON

cat > frontend/index.html <<'HTML'
<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="theme-color" content="#090d18" />
    <meta name="description" content="APIShield — API security verification and regression prevention." />
    <title>APIShield</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.jsx"></script>
  </body>
</html>
HTML

cat > frontend/vite.config.js <<'JS'
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
});
JS

cat > frontend/src/main.jsx <<'JS'
import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Shield, LayoutDashboard, FileCode2, ShieldCheck, Activity,
  Settings, LogOut, Plus, RefreshCw, Upload, ChevronRight,
  CheckCircle2, AlertTriangle, XCircle, CircleHelp, Lock,
  Menu, X, KeyRound, Server, Clock3, Search, ExternalLink
} from "lucide-react";
import "./style.css";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

function App() {
  const [token, setToken] = useState(localStorage.getItem("apishield_token") || "");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authError, setAuthError] = useState("");
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState("overview");
  const [projectId, setProjectId] = useState(localStorage.getItem("apishield_project") || "");
  const [projectInput, setProjectInput] = useState(projectId);
  const [health, setHealth] = useState("checking");
  const [policies, setPolicies] = useState([]);
  const [contracts, setContracts] = useState([]);
  const [runs, setRuns] = useState([]);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [contract, setContract] = useState("");
  const [policyName, setPolicyName] = useState("");
  const [policyType, setPolicyType] = useState("tenant_isolation");
  const [policyConfig, setPolicyConfig] = useState('{"tenant_field":"tenant_id"}');
  const [busy, setBusy] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const request = useCallback(async (path, options = {}) => {
    const response = await fetch(`${API}${path}`, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(options.headers || {}),
      },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.detail;
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail || `HTTP ${response.status}`));
    }
    return data;
  }, [token]);

  const refresh = useCallback(async () => {
    if (!token || !projectId) return;
    setBusy(true);
    setError("");
    try {
      const [p, c, v] = await Promise.all([
        request(`/projects/${projectId}/policies`),
        request(`/projects/${projectId}/contracts`),
        request(`/projects/${projectId}/verifications`),
      ]);
      setPolicies(p.policies || []);
      setContracts(c.versions || []);
      setRuns(v.runs || []);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }, [token, projectId, request]);

  useEffect(() => {
    fetch(`${API}/health`)
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(() => setHealth("online"))
      .catch(() => setHealth("offline"));
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function login(e) {
    e.preventDefault();
    setLoading(true);
    setAuthError("");
    try {
      const data = await request("/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      localStorage.setItem("apishield_token", data.access_token);
      setToken(data.access_token);
    } catch (e) {
      setAuthError(e.message);
    } finally {
      setLoading(false);
    }
  }

  function logout() {
    localStorage.removeItem("apishield_token");
    setToken("");
    setPolicies([]);
    setContracts([]);
    setRuns([]);
  }

  function selectProject(e) {
    e.preventDefault();
    const id = projectInput.trim();
    if (!/^\d+$/.test(id) || Number(id) < 1) {
      setError("Enter a valid numeric project ID.");
      return;
    }
    localStorage.setItem("apishield_project", id);
    setProjectId(id);
    setError("");
    setMessage("Project selected.");
  }

  async function importContract(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const data = await request(`/projects/${projectId}/contracts`, {
        method: "POST",
        body: JSON.stringify({ content: contract }),
      });
      setMessage(data.duplicate ? "This contract version already exists." : `Contract version ${data.contract.version} imported.`);
      setContract("");
      await refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function createPolicy(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const config = JSON.parse(policyConfig);
      await request(`/projects/${projectId}/policies`, {
        method: "POST",
        body: JSON.stringify({
          name: policyName,
          policy_type: policyType,
          enabled: true,
          config,
        }),
      });
      setPolicyName("");
      setMessage("Security policy created.");
      await refresh();
    } catch (e) {
      setError(e instanceof SyntaxError ? "Policy configuration must be valid JSON." : e.message);
    } finally {
      setBusy(false);
    }
  }

  async function runVerification() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const data = await request(`/projects/${projectId}/verifications`, {
        method: "POST",
        body: JSON.stringify({ contexts: {} }),
      });
      setMessage(`Verification run #${data.run_id} completed: ${data.status}. Missing runtime contexts remain UNVERIFIED.`);
      await refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function loadRegression() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const data = await request(`/projects/${projectId}/contracts/regression`);
      setMessage(`Regression analysis: ${data.regression_summary?.findings ?? 0} findings. Review required: ${data.regression_summary?.requires_review ?? 0}.`);
      setPage("contracts");
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  const ready = Boolean(token && projectId);
  const stats = [
    { label: "Security policies", value: policies.length, icon: ShieldCheck, tone: "blue" },
    { label: "Contract versions", value: contracts.length, icon: FileCode2, tone: "purple" },
    { label: "Verification runs", value: runs.length, icon: Activity, tone: "green" },
    { label: "Latest status", value: runs[0]?.status || "—", icon: Clock3, tone: "orange" },
  ];

  if (!token) return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="brand-mark"><Shield size={25}/></div>
        <div className="eyebrow">API SECURITY PLATFORM</div>
        <h1>Secure your APIs.<br/><span>Prevent regressions.</span></h1>
        <p className="muted">Sign in to your APIShield workspace.</p>
        <form onSubmit={login} className="auth-form">
          <label>Email address</label>
          <input type="email" required value={email} onChange={e => setEmail(e.target.value)} placeholder="you@company.com"/>
          <label>Password</label>
          <input type="password" required value={password} onChange={e => setPassword(e.target.value)} placeholder="Your password"/>
          {authError && <div className="alert error">{authError}</div>}
          <button className="primary full" disabled={loading}>{loading ? "Signing in…" : "Sign in"} <ChevronRight size={17}/></button>
        </form>
        <div className="auth-foot"><Lock size={13}/> Protected by APIShield authentication</div>
      </div>
      <div className="auth-decoration"><div className="orb orb-one"/><div className="orb orb-two"/><div className="grid-pattern"/></div>
    </div>
  );

  const nav = [
    ["overview", "Overview", LayoutDashboard],
    ["contracts", "API contracts", FileCode2],
    ["policies", "Security policies", ShieldCheck],
    ["verification", "Verification", Activity],
  ];

  function statusIcon(status) {
    if (status === "PASS") return <CheckCircle2 className="status-pass"/>;
    if (status === "FAIL") return <XCircle className="status-fail"/>;
    return <CircleHelp className="status-unknown"/>;
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileOpen ? "open" : ""}`}>
        <div className="side-brand"><div className="brand-mark small"><Shield size={19}/></div><span>API<span className="brand-light">Shield</span></span><button className="mobile-close" onClick={() => setMobileOpen(false)}><X/></button></div>
        <div className="workspace-label">WORKSPACE</div>
        <div className="workspace"><div className="workspace-icon">A</div><div><strong>APIShield</strong><small>Security workspace</small></div></div>
        <div className="nav-label">PLATFORM</div>
        <nav>{nav.map(([id, label, Icon]) => <button key={id} className={`nav-item ${page === id ? "active" : ""}`} onClick={() => {setPage(id);setMobileOpen(false);}}><Icon size={18}/>{label}{page === id && <span className="nav-indicator"/>}</button>)}</nav>
        <div className="sidebar-bottom">
          <div className="api-status"><span className={`pulse ${health}`}/><span>API {health}</span><span className="api-port">:8000</span></div>
          <button className="nav-item" onClick={logout}><LogOut size={18}/>Sign out</button>
          <div className="version">APISHIELD · VERSION 1.0.0</div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <button className="mobile-menu" onClick={() => setMobileOpen(true)}><Menu/></button>
          <div className="breadcrumb">Workspace <ChevronRight size={14}/> <strong>{nav.find(n => n[0] === page)?.[1]}</strong></div>
          <div className="top-actions"><span className="secure-tag"><Lock size={13}/> Secure session</span><div className="avatar">{email?.[0]?.toUpperCase() || "U"}</div></div>
        </header>

        <div className="content">
          <div className="page-heading">
            <div><div className="eyebrow">SECURITY CONTROL CENTER</div><h1>{nav.find(n => n[0] === page)?.[1]}</h1><p>Monitor API security posture and prevent security regressions.</p></div>
            <button className="secondary refresh-btn" onClick={refresh} disabled={busy}><RefreshCw size={15} className={busy ? "spin" : ""}/> Refresh</button>
          </div>

          {!projectId ? (
            <section className="panel project-select">
              <div className="panel-icon"><Server/></div><h2>Select a project</h2>
              <p>Enter a project ID belonging to an organization you have access to.</p>
              <form onSubmit={selectProject} className="inline-form"><input value={projectInput} onChange={e => setProjectInput(e.target.value)} placeholder="Project ID" inputMode="numeric"/><button className="primary">Open project <ChevronRight size={16}/></button></form>
              <p className="hint">You can obtain project IDs from your backend project records or API.</p>
            </section>
          ) : (
            <>
              <div className="project-bar"><div><span className="project-dot"/> ACTIVE PROJECT <strong>#{projectId}</strong></div><button onClick={() => {localStorage.removeItem("apishield_project");setProjectId("");setProjectInput("");}} className="text-button">Change project</button></div>
              {message && <div className="alert success"><CheckCircle2 size={17}/>{message}<button onClick={() => setMessage("")}><X size={15}/></button></div>}
              {error && <div className="alert error"><AlertTriangle size={17}/>{error}<button onClick={() => setError("")}><X size={15}/></button></div>}

              {page === "overview" && <>
                <div className="stats-grid">{stats.map(s => <div className="stat-card" key={s.label}><div className={`stat-icon ${s.tone}`}><s.icon size={19}/></div><div className="stat-label">{s.label}</div><div className="stat-value">{s.value}</div><div className="stat-foot">Project #{projectId}</div></div>)}</div>
                <div className="dashboard-grid">
                  <section className="panel"><div className="panel-head"><div><h2>Recent verification runs</h2><p>Latest security verification activity</p></div><button className="text-button" onClick={() => setPage("verification")}>View all <ChevronRight size={14}/></button></div>
                    {runs.length ? <div className="table-wrap"><table><thead><tr><th>RUN</th><th>STATUS</th><th>POLICIES</th><th>DATE</th></tr></thead><tbody>{runs.slice(0,5).map(r=><tr key={r.id}><td className="mono">#{r.id}</td><td><span className={`pill ${r.status.toLowerCase()}`}>{r.status}</span></td><td>{r.total}</td><td>{r.created_at ? new Date(r.created_at).toLocaleString() : "—"}</td></tr>)}</tbody></table></div> : <Empty icon={Activity} title="No verification runs yet" text="Run your first policy verification to see results here."/>}
                  </section>
                  <section className="panel quick-panel"><div className="panel-head"><div><h2>Quick actions</h2><p>Continue securing your API</p></div></div>
                    <button className="quick-action" onClick={() => setPage("contracts")}><div className="quick-icon purple"><Upload/></div><div><strong>Import API contract</strong><small>Analyze an OpenAPI specification</small></div><ChevronRight/></button>
                    <button className="quick-action" onClick={() => setPage("policies")}><div className="quick-icon blue"><ShieldCheck/></div><div><strong>Create security policy</strong><small>Define authorization requirements</small></div><ChevronRight/></button>
                    <button className="quick-action" onClick={runVerification} disabled={busy}><div className="quick-icon green"><Activity/></div><div><strong>Run verification</strong><small>Evaluate saved policies</small></div><ChevronRight/></button>
                  </section>
                </div>
                <section className="panel info-panel"><div className="info-symbol"><CircleHelp/></div><div><strong>Verification transparency</strong><p>Context simulations do not contact live APIs. Results without supplied verification context are marked UNVERIFIED, not PASS.</p></div></section>
              </>}

              {page === "contracts" && <>
                <section className="panel"><div className="panel-head"><div><h2>Import OpenAPI contract</h2><p>Upload the API specification as JSON or YAML text.</p></div><FileCode2 className="panel-title-icon"/></div>
                  <form onSubmit={importContract}><textarea className="code-input" value={contract} onChange={e => setContract(e.target.value)} placeholder={'openapi: 3.1.0\ninfo:\n  title: Example API\n  version: 1.0.0\npaths:\n  /users:\n    get:\n      security:\n        - BearerAuth: []\n      responses:\n        "200":\n          description: OK'} required/><div className="form-footer"><span className="hint">Maximum size: 1 MB · OpenAPI 3.0 / 3.1</span><button className="primary" disabled={busy || !contract.trim()}><Upload size={16}/> Import contract</button></div></form>
                </section>
                <section className="panel"><div className="panel-head"><div><h2>Contract history</h2><p>Previously imported API versions</p></div><button className="secondary" onClick={loadRegression} disabled={busy}>Analyze regression <Activity size={15}/></button></div>
                  {contracts.length ? <div className="table-wrap"><table><thead><tr><th>VERSION</th><th>API TITLE</th><th>OPENAPI</th><th>ENDPOINTS</th><th>ISSUES</th><th>IMPORTED</th></tr></thead><tbody>{contracts.map(c=><tr key={c.id}><td className="mono">v{c.version}</td><td>{c.title || "Untitled API"}</td><td>{c.openapi_version}</td><td>{c.endpoint_count}</td><td>{c.issue_count}</td><td>{c.created_at ? new Date(c.created_at).toLocaleDateString() : "—"}</td></tr>)}</tbody></table></div> : <Empty icon={FileCode2} title="No contracts imported" text="Import an OpenAPI specification to begin contract analysis."/>}
                </section>
              </>}

              {page === "policies" && <>
                <section className="panel"><div className="panel-head"><div><h2>Create security policy</h2><p>Define a rule to evaluate within your project.</p></div><ShieldCheck className="panel-title-icon"/></div>
                  <form onSubmit={createPolicy} className="policy-form"><div className="field"><label>Policy name</label><input value={policyName} onChange={e=>setPolicyName(e.target.value)} placeholder="e.g. Enforce tenant isolation" required/></div><div className="field"><label>Policy type</label><select value={policyType} onChange={e=>{setPolicyType(e.target.value);setPolicyConfig(e.target.value==="tenant_isolation"?'{"tenant_field":"tenant_id"}':e.target.value==="role_access"?'{"allowed_roles":["admin"]}':'{"owner_field":"user_id"}');}}><option value="tenant_isolation">Tenant isolation</option><option value="role_access">Role access</option><option value="resource_ownership">Resource ownership</option></select></div><div className="field"><label>Configuration (JSON)</label><textarea className="json-input" value={policyConfig} onChange={e=>setPolicyConfig(e.target.value)} required/></div><div className="form-footer"><span className="hint">Policy configuration is validated by the backend.</span><button className="primary" disabled={busy || !policyName.trim()}><Plus size={16}/> Create policy</button></div></form>
                </section>
                <section className="panel"><div className="panel-head"><div><h2>Saved policies</h2><p>{policies.length} policies configured for this project</p></div></div>
                  {policies.length ? <div className="table-wrap"><table><thead><tr><th>POLICY</th><th>TYPE</th><th>STATUS</th><th>CONFIGURATION</th></tr></thead><tbody>{policies.map(p=><tr key={p.id}><td><strong>{p.name}</strong><div className="subtext mono">{p.policy_uid}</div></td><td>{p.policy_type.replaceAll("_"," ")}</td><td><span className={`pill ${p.enabled ? "pass" : "unknown"}`}>{p.enabled ? "ENABLED" : "DISABLED"}</span></td><td><code>{JSON.stringify(p.config)}</code></td></tr>)}</tbody></table></div> : <Empty icon={ShieldCheck} title="No policies configured" text="Create your first security policy above."/>}
                </section>
              </>}

              {page === "verification" && <>
                <section className="panel verify-banner"><div><div className="eyebrow">POLICY VERIFICATION</div><h2>Evaluate your security controls</h2><p>Run a context simulation against the saved policies. No live API requests are made.</p></div><button className="primary" onClick={runVerification} disabled={busy}><Activity size={17}/>{busy ? "Running…" : "Run verification"}</button></section>
                <div className="stats-grid compact"><div className="stat-card"><div className="stat-label">Total policies</div><div className="stat-value">{runs[0]?.total ?? "—"}</div></div><div className="stat-card"><div className="stat-label">Passed</div><div className="stat-value success-text">{runs[0]?.passed ?? "—"}</div></div><div className="stat-card"><div className="stat-label">Failed</div><div className="stat-value danger-text">{runs[0]?.failed ?? "—"}</div></div><div className="stat-card"><div className="stat-label">Unverified</div><div className="stat-value warning-text">{runs[0]?.unverified ?? "—"}</div></div></div>
                <section className="panel"><div className="panel-head"><div><h2>Verification history</h2><p>Persisted verification runs and summaries</p></div></div>
                  {runs.length ? <div className="table-wrap"><table><thead><tr><th>RUN</th><th>STATUS</th><th>TOTAL</th><th>PASSED</th><th>FAILED</th><th>UNVERIFIED</th><th>DATE</th></tr></thead><tbody>{runs.map(r=><tr key={r.id}><td className="mono">#{r.id}</td><td><span className={`pill ${r.status.toLowerCase()}`}>{r.status}</span></td><td>{r.total}</td><td className="success-text">{r.passed}</td><td className="danger-text">{r.failed}</td><td className="warning-text">{r.unverified}</td><td>{r.created_at ? new Date(r.created_at).toLocaleString() : "—"}</td></tr>)}</tbody></table></div> : <Empty icon={Activity} title="No verification history" text="Start a verification run to generate your first report."/>}
                </section>
                <div className="disclaimer"><AlertTriangle size={16}/><span>Current verification mode: context simulation. It does not establish the security of a live API. A PASS only means the supplied simulation context satisfied the configured policy.</span></div>
              </>}
            </>
          )}
          <footer><span>© 2026 APIShield</span><span>API Security Verification Platform</span><a href={`${API}/docs`} target="_blank" rel="noreferrer">API documentation <ExternalLink size={12}/></a></footer>
        </div>
      </main>
    </div>
  );
}

function Empty({icon: Icon, title, text}) {
  return <div className="empty-state"><div><Icon size={22}/></div><strong>{title}</strong><p>{text}</p></div>;
}

createRoot(document.getElementById("root")).render(<App/>);
JS

cat > frontend/src/style.css <<'CSS'
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=DM+Sans:wght@400;500;600;700;800&display=swap');
:root{font-family:'DM Sans',sans-serif;color:#e8edf7;background:#090d18;font-synthesis:none;text-rendering:optimizeLegibility;font-optical-sizing:auto;font-weight:400;--bg:#090d18;--panel:#111827;--panel2:#151f31;--line:#263247;--muted:#8996ab;--text:#e8edf7;--blue:#5b8cff;--cyan:#69d6dc}
*{box-sizing:border-box}body{margin:0;min-width:320px;background:var(--bg)}button,input,textarea,select{font:inherit}button{cursor:pointer}button:disabled{opacity:.55;cursor:not-allowed}.app-shell{min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:248px;background:#0d1422;border-right:1px solid #202b3d;padding:25px 16px;display:flex;flex-direction:column;z-index:5}.side-brand{height:42px;display:flex;align-items:center;gap:11px;padding:0 9px;font-size:19px;font-weight:800;letter-spacing:-.7px}.brand-mark{width:48px;height:48px;display:grid;place-items:center;border-radius:15px;background:linear-gradient(145deg,#477cff,#5bd1d4);color:white;box-shadow:0 8px 28px #477cff33}.brand-mark.small{width:32px;height:32px;border-radius:10px}.brand-light{color:#8eacd9}.workspace-label,.nav-label{font-size:10px;letter-spacing:1.4px;color:#65738b;font-weight:700;margin:36px 10px 12px}.workspace{display:flex;align-items:center;gap:11px;padding:12px 10px;background:#151f30;border:1px solid #26354b;border-radius:10px}.workspace-icon{width:34px;height:34px;display:grid;place-items:center;background:#28446f;color:#a9caff;border-radius:9px;font-weight:800}.workspace strong,.workspace small{display:block}.workspace strong{font-size:12px}.workspace small{font-size:10px;color:var(--muted);margin-top:3px}.nav-label{margin-top:32px}.sidebar nav{display:grid;gap:5px}.nav-item{height:43px;width:100%;border:0;background:transparent;color:#91a0b7;border-radius:8px;display:flex;align-items:center;gap:12px;padding:0 12px;text-align:left;font-size:12px;position:relative}.nav-item:hover{background:#172338;color:#e6edfa}.nav-item.active{background:#1a2a46;color:#a9c9ff}.nav-indicator{position:absolute;right:0;width:3px;height:22px;border-radius:3px;background:#6d9cff}.sidebar-bottom{margin-top:auto}.api-status{height:40px;border:1px solid #24344a;background:#121d2d;border-radius:8px;display:flex;align-items:center;gap:9px;padding:0 11px;font-size:11px;color:#b3c1d5;margin-bottom:13px}.pulse{width:7px;height:7px;border-radius:50%;background:#e5a74b}.pulse.online{background:#42d69b;box-shadow:0 0 10px #42d69b88}.pulse.offline{background:#f36f7e}.api-port{margin-left:auto;color:#66758b;font-family:'DM Mono',monospace}.version{font-size:9px;color:#5e6b80;letter-spacing:1px;padding:18px 9px 0}.main{margin-left:248px;min-height:100vh}.topbar{height:68px;border-bottom:1px solid #1d293b;display:flex;align-items:center;justify-content:space-between;padding:0 38px;background:#0c1320}.breadcrumb{display:flex;align-items:center;gap:9px;color:#77869e;font-size:11px}.breadcrumb strong{color:#d9e2f1;font-weight:600}.top-actions{display:flex;align-items:center;gap:18px}.secure-tag{display:flex;align-items:center;gap:7px;font-size:10px;color:#91a5be}.avatar{width:31px;height:31px;display:grid;place-items:center;border-radius:50%;background:#29436c;color:#c6dcff;font-weight:700;font-size:12px}.content{max-width:1420px;margin:auto;padding:38px 42px 20px}.page-heading{display:flex;justify-content:space-between;align-items:flex-end;margin-bottom:27px}.eyebrow{font-size:9px;font-weight:700;letter-spacing:1.6px;color:#6f9eff;margin-bottom:9px}.page-heading h1,.auth-card h1{font-size:29px;letter-spacing:-1.1px;margin:0;font-weight:700}.page-heading p{font-size:12px;color:var(--muted);margin:8px 0 0}.primary,.secondary{display:inline-flex;align-items:center;justify-content:center;gap:9px;padding:10px 15px;border-radius:8px;font-size:11px;font-weight:700;border:1px solid transparent;transition:.2s}.primary{background:linear-gradient(110deg,#477bfa,#527de0);color:white;box-shadow:0 5px 18px #477bfa25}.primary:hover{filter:brightness(1.12);transform:translateY(-1px)}.secondary{background:#151f30;border-color:#2a3850;color:#c4d1e5}.secondary:hover{border-color:#5877a6}.refresh-btn{height:36px}.stats-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:15px;margin-bottom:18px}.stat-card,.panel{background:linear-gradient(145deg,#121c2c,#101827);border:1px solid #263247;border-radius:11px}.stat-card{padding:17px 18px;min-height:135px}.stat-icon{width:34px;height:34px;border-radius:9px;display:grid;place-items:center;margin-bottom:13px}.stat-icon.blue,.quick-icon.blue{background:#1c3154;color:#82adff}.stat-icon.purple,.quick-icon.purple{background:#33274f;color:#c09aff}.stat-icon.green,.quick-icon.green{background:#173b37;color:#6ed9b0}.stat-icon.orange{background:#463322;color:#f1b46f}.stat-label{font-size:10px;color:#9ba9bd}.stat-value{font-size:25px;font-weight:700;letter-spacing:-.7px;margin-top:4px}.stat-foot{font-size:9px;color:#64748a;margin-top:4px}.dashboard-grid{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(260px,.85fr);gap:16px}.panel{padding:20px;margin-bottom:17px;min-width:0}.panel-head{display:flex;justify-content:space-between;align-items:center;gap:15px;margin-bottom:18px}.panel h2{font-size:14px;letter-spacing:-.2px;margin:0}.panel-head p,.project-select>p,.verify-banner p{font-size:10px;color:var(--muted);margin:6px 0 0}.panel-title-icon{color:#779edc;width:21px}.text-button{background:none;border:0;color:#82aaff;font-size:10px;display:inline-flex;align-items:center;gap:4px}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;text-align:left;white-space:nowrap}th{font-size:9px;letter-spacing:.8px;color:#718099;font-weight:700;padding:11px 10px;border-bottom:1px solid #29364a}td{font-size:10px;color:#bdc9da;padding:13px 10px;border-bottom:1px solid #202d40}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:#ffffff05}.mono,code{font-family:'DM Mono',monospace}.pill{font-size:8px;font-weight:700;letter-spacing:.5px;border-radius:20px;padding:5px 8px;background:#293345;color:#b7c2d4}.pill.pass{background:#153b35;color:#72ddb5}.pill.fail{background:#492b37;color:#ff9eaa}.pill.unverified,.pill.unknown{background:#443923;color:#f1c47c}.empty-state{min-height:165px;display:flex;align-items:center;justify-content:center;flex-direction:column;text-align:center}.empty-state>div{width:42px;height:42px;border:1px solid #2d3d55;background:#19263a;border-radius:12px;display:grid;place-items:center;color:#80a8e8;margin-bottom:12px}.empty-state strong{font-size:11px}.empty-state p{font-size:10px;color:#8391a6;margin:6px 0 0}.quick-panel{padding-bottom:10px}.quick-action{width:100%;display:flex;align-items:center;gap:11px;padding:13px 2px;border:0;border-top:1px solid #263247;background:transparent;color:#dce5f3;text-align:left}.quick-action>div:nth-child(2){flex:1}.quick-action>svg{width:15px;color:#6f829f}.quick-action strong,.quick-action small{display:block}.quick-action strong{font-size:10px}.quick-action small{font-size:9px;color:#8290a5;margin-top:4px}.quick-icon{width:33px;height:33px;border-radius:9px;display:grid;place-items:center}.quick-icon svg{width:16px}.info-panel{display:flex;align-items:center;gap:13px;padding:15px 18px}.info-symbol{width:32px;height:32px;display:grid;place-items:center;border-radius:9px;background:#1a2b46;color:#83aaff}.info-symbol svg{width:17px}.info-panel strong{font-size:10px}.info-panel p{font-size:10px;color:#8d9bb0;margin:4px 0 0}.project-bar{height:42px;display:flex;justify-content:space-between;align-items:center;padding:0 13px;background:#111d2e;border:1px solid #273a53;border-radius:8px;margin-bottom:16px;font-size:9px;letter-spacing:.7px;color:#8a9bb3}.project-bar strong{font-family:'DM Mono',monospace;color:#c5d7f0;margin-left:8px}.project-dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:#53d4a1;margin-right:8px}.alert{display:flex;align-items:center;gap:9px;border-radius:8px;padding:11px 13px;font-size:10px;margin-bottom:14px}.alert button{margin-left:auto;background:none;border:0;color:inherit;display:grid;place-items:center}.alert.success{background:#14342e;border:1px solid #245a4c;color:#83e0bb}.alert.error{background:#3c202b;border:1px solid #653242;color:#ff9dac}.code-input,.json-input{width:100%;resize:vertical;background:#0b1220;color:#c8d8ee;border:1px solid #2a3a53;border-radius:8px;padding:15px;font-family:'DM Mono',monospace;font-size:11px;line-height:1.7;outline:none}.code-input{min-height:260px}.json-input{min-height:90px}.code-input:focus,.json-input:focus,input:focus,select:focus{border-color:#648ee4;box-shadow:0 0 0 3px #648ee41c;outline:none}.form-footer{display:flex;align-items:center;justify-content:space-between;gap:15px;margin-top:14px}.hint{font-size:9px;color:#718098}.field{display:grid;gap:8px;margin-bottom:15px}.field label,.auth-form label{font-size:10px;color:#9baac0;font-weight:600}.field input,.field select,.inline-form input,.auth-form input{width:100%;height:39px;background:#0b1321;border:1px solid #2b3a51;border-radius:7px;padding:0 12px;color:#e3ebf7;font-size:11px}.field select option{background:#111827}.policy-form{max-width:700px}.subtext{font-size:8px;color:#6e7d92;margin-top:5px}.verify-banner{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:24px}.verify-banner h2{font-size:18px;margin:0}.verify-banner p{max-width:550px;line-height:1.6}.compact .stat-card{min-height:92px}.compact .stat-value{margin-top:12px}.success-text{color:#70d8ad!important}.danger-text{color:#ff8e9c!important}.warning-text{color:#edc078!important}.disclaimer{display:flex;align-items:flex-start;gap:10px;padding:13px 15px;border:1px solid #57472e;background:#292316;border-radius:8px;color:#e7c58b;font-size:10px;line-height:1.6}.disclaimer svg{flex-shrink:0;width:16px}.project-select{max-width:570px;margin:55px auto;padding:30px}.panel-icon{width:42px;height:42px;display:grid;place-items:center;background:#1c3154;color:#8bb3ff;border-radius:11px;margin-bottom:17px}.project-select h2{font-size:18px}.inline-form{display:flex;gap:9px;margin-top:20px}.inline-form input{flex:1}.project-select .hint{display:block;margin-top:13px}footer{display:flex;align-items:center;gap:22px;padding:24px 0 8px;color:#64738a;font-size:9px}footer span:nth-child(2){margin-right:auto}footer a{display:flex;align-items:center;gap:5px;color:#8ea9d2;text-decoration:none}.mobile-menu,.mobile-close{display:none}.auth-shell{min-height:100vh;display:grid;place-items:center;position:relative;overflow:hidden;background:radial-gradient(ellipse at 70% 50%,#172b49 0%,#0b1321 48%,#090d18 80%)}.auth-card{position:relative;z-index:2;width:min(420px,calc(100% - 36px));padding:38px;background:#101a2aee;border:1px solid #2a3b55;border-radius:17px;box-shadow:0 30px 100px #0007}.auth-card .brand-mark{margin-bottom:26px}.auth-card h1{font-size:31px;line-height:1.2}.auth-card h1 span{color:#82aaff}.muted{font-size:11px;color:#91a0b5;margin:12px 0 25px}.auth-form{display:grid;gap:9px}.auth-form label:not(:first-child){margin-top:9px}.auth-form input{height:43px}.full{width:100%;height:43px;margin-top:12px}.auth-foot{display:flex;align-items:center;justify-content:center;gap:7px;color:#6e819d;font-size:9px;margin-top:23px}.auth-decoration{position:absolute;inset:0;pointer-events:none}.orb{position:absolute;border-radius:50%;filter:blur(2px);border:1px solid #5982c522}.orb-one{width:440px;height:440px;right:7%;top:8%;box-shadow:inset 0 0 100px #477bfa0c,0 0 100px #477bfa0b}.orb-two{width:260px;height:260px;left:7%;bottom:5%;border-color:#64d6d522}.grid-pattern{position:absolute;inset:0;opacity:.12;background-image:linear-gradient(#6f8ab0 1px,transparent 1px),linear-gradient(90deg,#6f8ab0 1px,transparent 1px);background-size:55px 55px;mask-image:linear-gradient(90deg,transparent,#000,transparent)}.spin{animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}
@media(max-width:1050px){.content{padding:30px 25px}.stats-grid{gap:10px}.dashboard-grid{grid-template-columns:1fr}.sidebar{width:220px}.main{margin-left:220px}}
@media(max-width:720px){.sidebar{transform:translateX(-100%);transition:transform .22s;width:255px}.sidebar.open{transform:translateX(0);box-shadow:20px 0 60px #0008}.main{margin-left:0}.topbar{padding:0 17px;height:59px}.mobile-menu{display:grid;place-items:center;background:none;border:0;color:#cbd8eb}.mobile-close{display:grid;place-items:center;margin-left:auto;background:none;border:0;color:#91a3bd}.side-brand{width:100%}.content{padding:25px 16px}.page-heading{align-items:flex-start;gap:12px}.page-heading h1{font-size:24px}.page-heading p{max-width:260px;line-height:1.5}.stats-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.stat-card{min-height:120px}.verify-banner{align-items:flex-start;flex-direction:column}.top-actions{gap:9px}.secure-tag{font-size:0}.secure-tag svg{width:17px;height:17px}.form-footer{align-items:flex-start;flex-direction:column}.form-footer button{width:100%}.inline-form{flex-direction:column}.inline-form button{height:40px}.project-select{margin:25px auto;padding:22px}footer{flex-wrap:wrap;gap:10px}footer span:nth-child(2){margin-right:0}.compact .stat-card{min-height:85px}}
CSS

cat > frontend/.env.example <<'ENV'
VITE_API_URL=http://127.0.0.1:8000
ENV

cat > .gitignore <<'GIT'
.env
.venv/
__pycache__/
*.py[cod]
.pytest_cache/
.mypy_cache/
.ruff_cache/
*.db
*.sqlite3
node_modules/
frontend/dist/
.DS_Store
GIT

echo "Running database migrations..."
alembic upgrade head

echo "Installing frontend dependencies..."
cd frontend
if [ ! -d node_modules ]; then npm install; fi
npx vite build

cd ..
echo
echo "Starting APIShield backend and frontend..."
echo "Backend:  http://127.0.0.1:8000"
echo "API docs: http://127.0.0.1:8000/docs"
echo "Frontend: http://127.0.0.1:5173"
echo

uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 &
BACKEND_PID=$!

cleanup() {
  kill "$BACKEND_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

cd frontend
npm run dev -- --host 0.0.0.0
