import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Shield, LayoutDashboard, FileCode2, ShieldCheck, Activity,
  Settings, LogOut, Plus, RefreshCw, Upload, ChevronRight, Download, Filter, FileSearch,
  CheckCircle2, AlertTriangle, XCircle, CircleHelp, Lock,
  Menu, X, KeyRound, Server, Clock3, Search, ExternalLink
} from "lucide-react";
import "./style.css";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

function verificationFields(policy) {
  const config = policy.config || {};

  if (policy.policy_type === "role_access") {
    return [
      { key: "user_role", label: "User role", placeholder: "admin" },
    ];
  }

  if (policy.policy_type === "tenant_isolation") {
    const field = config.tenant_field || "tenant_id";
    return [
      { key: "user_tenant_id", label: "User tenant ID", placeholder: "tenant-001" },
      { key: field, label: `Resource ${field}`, placeholder: "tenant-001" },
    ];
  }

  if (policy.policy_type === "resource_ownership") {
    const field = config.owner_field || "user_id";

    if (field === "user_id") {
      return [
        {
          key: "user_id",
          label: "User ID / resource owner",
          placeholder: "user-001",
          help: "Both values use the same field. Set owner_field to owner_id in the policy configuration to test ownership mismatches.",
        },
      ];
    }

    return [
      { key: "user_id", label: "User ID", placeholder: "user-001" },
      { key: field, label: `Resource ${field}`, placeholder: "user-001" },
    ];
  }

  return [];
}


function App() {
  const [token, setToken] = useState(localStorage.getItem("apishield_token") || "");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isRegistering, setIsRegistering] = useState(false);
  const [organizationName, setOrganizationName] = useState("");
  const [organizationSlug, setOrganizationSlug] = useState("");
  const [authError, setAuthError] = useState("");
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState("overview");
  const [projectId, setProjectId] = useState(localStorage.getItem("apishield_project") || "");
  const [projectInput, setProjectInput] = useState(projectId);
  const [organizations, setOrganizations] = useState([]);
  const [selectedOrganization, setSelectedOrganization] = useState("");
  const [newProjectName, setNewProjectName] = useState("");
  const [organizationsLoading, setOrganizationsLoading] = useState(false);
  const [health, setHealth] = useState("checking");
  const [policies, setPolicies] = useState([]);
  const [verificationContexts, setVerificationContexts] = useState({});
  const [runtimeBaseUrl, setRuntimeBaseUrl] = useState("");
  const [lastVerification, setLastVerification] = useState(null);
  const [contracts, setContracts] = useState([]);
  const [runs, setRuns] = useState([]);
  const [selectedRun, setSelectedRun] = useState(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [contract, setContract] = useState("");
  const [policyName, setPolicyName] = useState("");
  const [policyType, setPolicyType] = useState("tenant_isolation");
  const [policyConfig, setPolicyConfig] = useState('{"tenant_field":"tenant_id"}');
  const [busy, setBusy] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [analysisData, setAnalysisData] = useState(null);
  const [analysisVersion, setAnalysisVersion] = useState("");
  const [findingFilter, setFindingFilter] = useState("all");
  const [expandedFinding, setExpandedFinding] = useState(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [regressionData, setRegressionData] = useState(null);
  const [verificationRegression, setVerificationRegression] = useState(null);
  const [verificationHistory, setVerificationHistory] = useState(null);
  const [regressionLoading, setRegressionLoading] = useState(false);
  const [expandedRegression, setExpandedRegression] = useState(null);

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

  const loadOrganizations = useCallback(async () => {
    if (!token) return;
    setOrganizationsLoading(true);
    try {
      const data = await request("/organizations/me");
      const items = data.organizations || [];
      setOrganizations(items);

      const savedOrg = localStorage.getItem("apishield_organization");
      const selected = items.find(o => String(o.id) === savedOrg) || items[0];

      if (selected) {
        setSelectedOrganization(String(selected.id));

        const allProjects = items.flatMap(o => o.projects || []);
        const current = allProjects.find(p => String(p.id) === projectId);

        if (!current && projectId) {
          localStorage.removeItem("apishield_project");
          setProjectId("");
          setProjectInput("");
        }
      } else {
        setSelectedOrganization("");
        localStorage.removeItem("apishield_project");
        setProjectId("");
      }
    } catch (e) {
      setError(e.message);
    } finally {
      setOrganizationsLoading(false);
    }
  }, [token, request, projectId]);

  useEffect(() => {
    loadOrganizations();
  }, [loadOrganizations]);

  async function createProject(e) {
    e.preventDefault();
    const name = newProjectName.trim();

    if (!selectedOrganization || name.length < 2) {
      setError("Select an organization and enter a project name.");
      return;
    }

    setBusy(true);
    setError("");
    setMessage("");

    try {
      const project = await request(
        `/organizations/${selectedOrganization}/projects`,
        {
          method: "POST",
          body: JSON.stringify({ name }),
        }
      );

      localStorage.setItem("apishield_project", String(project.id));
      localStorage.setItem("apishield_organization", selectedOrganization);
      setProjectId(String(project.id));
      setProjectInput(String(project.id));
      setNewProjectName("");
      setMessage(`Project "${project.name}" created.`);
      await loadOrganizations();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  function chooseProject(id, organizationId) {
    if (!id) return;
    localStorage.setItem("apishield_project", String(id));
    localStorage.setItem("apishield_organization", String(organizationId));
    setProjectId(String(id));
    setProjectInput(String(id));
    setSelectedOrganization(String(organizationId));
    setRegressionData(null);
    setVerificationRegression(null);
    setVerificationHistory(null);
    setVerificationHistory(null);
    setExpandedRegression(null);
    setError("");
    setMessage("Project selected.");
  }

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

  async function register(e) {
    e.preventDefault();
    setLoading(true);
    setAuthError("");
    try {
      await request("/auth/register", {
        method: "POST",
        body: JSON.stringify({
          email,
          password,
          organization_name: organizationName,
          organization_slug: organizationSlug,
        }),
      });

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
    localStorage.removeItem("apishield_project");
    localStorage.removeItem("apishield_organization");
    setToken("");
    setProjectId("");
    setOrganizations([]);
    setSelectedOrganization("");
    setPolicies([]);
    setContracts([]);
    setRuns([]);
    setRegressionData(null);
    setVerificationRegression(null);
    setVerificationHistory(null);
    setVerificationHistory(null);
    setExpandedRegression(null);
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
      const contexts = {};

      for (const policy of policies) {
        const values = verificationContexts[policy.policy_uid] || {};
        const supplied = Object.fromEntries(
          Object.entries(values)
            .filter(([, value]) => typeof value === "string" && value.trim() !== "")
            .map(([key, value]) => [key, value.trim()])
        );

        if (Object.keys(supplied).length > 0) {
          contexts[policy.policy_uid] = supplied;
        }
      }

      const data = await request(`/projects/${projectId}/verifications`, {
        method: "POST",
        body: JSON.stringify({
          contexts,
          ...(runtimeBaseUrl.trim()
            ? { runtime_base_url: runtimeBaseUrl.trim() }
            : {}),
        }),
      });

      setLastVerification(data);
      setMessage(
        `Verification run #${data.run_id}: ${data.status}. ${data.passed} passed, ${data.failed} failed, ${data.unverified} unverified.`
      );
      await refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function loadVerificationRun(runId) {
    setError("");
    try {
      const data = await request(`/projects/${projectId}/verifications/${runId}`);
      setSelectedRun(data);
    } catch (e) {
      setError(e.message);
    }
  }

  function downloadVerificationReport() {
    if (!selectedRun) return;

    const report = {
      report_type: "APIShield Security Assessment",
      report_version: "1.0",
      generated_at: new Date().toISOString(),
      project_id: Number(projectId),
      verification: {
        run_id: selectedRun.run_id,
        status: selectedRun.status,
        total: selectedRun.total,
        passed: selectedRun.passed,
        failed: selectedRun.failed,
        unverified: selectedRun.unverified,
        execution_type: selectedRun.execution_type,
        live_api_test_performed: selectedRun.live_api_test_performed,
        runtime: selectedRun.runtime || null,
        findings: selectedRun.results || [],
      },
      interpretation: {
        PASS: "The evaluated check passed under the supplied conditions.",
        FAIL: "The evaluated check failed under the supplied conditions.",
        UNVERIFIED: "The check could not be conclusively verified.",
        limitation: "Runtime endpoint availability does not prove API security.",
      },
    };

    const blob = new Blob(
      [JSON.stringify(report, null, 2)],
      { type: "application/json" }
    );
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `apishield-report-run-${selectedRun.run_id}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function downloadVerificationPDF() {
    if (!selectedRun) return;

    const { jsPDF } = await import("jspdf");
    const doc = new jsPDF();
    const pageWidth = doc.internal.pageSize.getWidth();
    const pageHeight = doc.internal.pageSize.getHeight();
    const margin = 18;
    const contentWidth = pageWidth - margin * 2;
    let y = 20;

    function addText(value, options = {}) {
      const text = String(value ?? "N/A");
      const lines = doc.splitTextToSize(text, contentWidth);
      const lineHeight = options.lineHeight || 6;
      const fontSize = options.size || 10;
      const maxLines = Math.max(
        1,
        Math.floor((pageHeight - 38) / lineHeight)
      );

      doc.setFont("helvetica", options.bold ? "bold" : "normal");
      doc.setFontSize(fontSize);

      for (let start = 0; start < lines.length; start += maxLines) {
        const chunk = lines.slice(start, start + maxLines);
        if (y + chunk.length * lineHeight > pageHeight - 18) {
          doc.addPage();
          y = 20;
        }
        doc.text(chunk, margin, y);
        y += chunk.length * lineHeight;
      }

      y += options.spacing ?? 3;
    }

    doc.setFont("helvetica", "bold");
    doc.setFontSize(21);
    doc.text("APIShield", margin, y);
    y += 9;

    doc.setFontSize(15);
    doc.text("Security Assessment Report", margin, y);
    y += 10;

    addText(`Verification Run #${selectedRun.run_id}`, { bold: true, size: 12 });
    addText(`Generated: ${new Date().toISOString()}`);
    addText(`Project ID: ${projectId}`);
    addText(`Status: ${selectedRun.status}`, { bold: true });
    addText(`Total checks: ${selectedRun.total} | Passed: ${selectedRun.passed} | Failed: ${selectedRun.failed} | Unverified: ${selectedRun.unverified}`);
    addText(`Execution type: ${selectedRun.execution_type || "N/A"}`);
    addText(`Live API test performed: ${selectedRun.live_api_test_performed ? "Yes" : "No"}`);

    addText("FINDINGS", { bold: true, size: 14, spacing: 5 });

    const findings = selectedRun.results || [];
    if (!findings.length) addText("No individual findings were returned.");

    findings.forEach((item, index) => {
      addText(`${index + 1}. ${item.policy_name || "Unnamed policy"}`, {
        bold: true, size: 11, spacing: 2
      });
      addText(`Status: ${item.status || "N/A"} | Type: ${item.policy_type || "N/A"}`);
      addText(`Policy UID: ${item.policy_uid || "N/A"}`);
      addText(`Reason: ${item.reason || "No reason provided."}`);
      if (item.evidence != null) {
        addText(`Evidence: ${JSON.stringify(item.evidence, null, 2)}`, {
          size: 8, lineHeight: 4.5
        });
      }
      y += 3;
    });

    addText("INTERPRETATION AND LIMITATIONS", {
      bold: true, size: 12, spacing: 4
    });
    addText("PASS: The evaluated check passed under the supplied conditions.");
    addText("FAIL: The evaluated check failed under the supplied conditions.");
    addText("UNVERIFIED: The check could not be conclusively verified.");
    addText("Runtime endpoint availability does not prove API security. Results should be interpreted within the scope of the supplied policies and test conditions.");

    const pageCount = doc.internal.getNumberOfPages();
    for (let page = 1; page <= pageCount; page++) {
      doc.setPage(page);
      doc.setFontSize(8);
      doc.setFont("helvetica", "normal");
      doc.text(
        `APIShield Security Assessment | Page ${page} of ${pageCount}`,
        margin,
        pageHeight - 9
      );
    }

    doc.save(`apishield-report-run-${selectedRun.run_id}.pdf`);
  }

  async function loadRegression() {
    if (!projectId) return;
    setRegressionLoading(true);
    setError("");
    setMessage("");
    try {
      const data = await request(`/projects/${projectId}/contracts/regression`);
      setRegressionData(data);
      setExpandedRegression(null);
      setPage("regression");
      setMessage(`Regression report generated: ${data.regression_summary?.findings ?? 0} findings require review.`);
    } catch (e) {
      setError(e.message);
    } finally {
      setRegressionLoading(false);
    }
  }

  async function loadVerificationRegression() {
    if (!projectId) return;
    setRegressionLoading(true);
    setError("");
    setMessage("");
    try {
      const data = await request(`/projects/${projectId}/verifications/regression`);
      setVerificationRegression(data);
      setMessage(
        `Verification regression analysis loaded for runs #${data.previous_run.id} → #${data.current_run.id}.`
      );
    } catch (e) {
      setError(e.message);
    } finally {
      setRegressionLoading(false);
    }
  }

  async function loadVerificationHistory() {
    if (!projectId) return;
    setRegressionLoading(true);
    setError("");
    try {
      const data = await request(`/projects/${projectId}/verifications/history`);
      setVerificationHistory(data);
    } catch (e) {
      setError(e.message);
    } finally {
      setRegressionLoading(false);
    }
  }

  function downloadRegression() {
    if (!regressionData) return;
    const report = {
      report: "APIShield Contract Regression Report",
      generated_at: new Date().toISOString(),
      project_id: Number(projectId),
      ...regressionData,
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `apishield-project-${projectId}-regression-report.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function loadSecurityAnalysis(version = null) {
    if (!projectId || !contracts.length) {
      setAnalysisData(null);
      setError("Import an OpenAPI contract before viewing security analysis.");
      return;
    }

    const selectedVersion = version || contracts[0].version;
    setAnalysisLoading(true);
    setError("");

    try {
      const data = await request(
        `/projects/${projectId}/contracts/${selectedVersion}`
      );
      setAnalysisData(data);
      setAnalysisVersion(String(selectedVersion));
      setExpandedFinding(null);
    } catch (e) {
      setError(e.message);
    } finally {
      setAnalysisLoading(false);
    }
  }

  function downloadAnalysis() {
    if (!analysisData?.security_analysis) return;

    const report = {
      report: "APIShield Security Analysis",
      generated_at: new Date().toISOString(),
      project_id: Number(projectId),
      contract_version: analysisData.version,
      contract: {
        title: analysisData.title,
        openapi_version: analysisData.openapi_version,
        endpoint_count: analysisData.endpoint_count,
        content_hash: analysisData.content_hash,
      },
      security_analysis: analysisData.security_analysis,
      limitations: {
        analysis_type: "Static OpenAPI contract analysis",
        runtime_verified: false,
        disclaimer: analysisData.security_analysis.analysis_metadata?.disclaimer
          || "This analysis does not execute requests against a live API.",
      },
    };

    const blob = new Blob(
      [JSON.stringify(report, null, 2)],
      { type: "application/json" }
    );
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `apishield-project-${projectId}-v${analysisData.version}-report.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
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
        <p className="muted">
          {isRegistering ? "Create your APIShield workspace." : "Sign in to your APIShield workspace."}
        </p>
        <form onSubmit={isRegistering ? register : login} className="auth-form">
          {isRegistering && <>
            <label>Organization name</label>
            <input type="text" required minLength={2} maxLength={120}
              value={organizationName} onChange={e => setOrganizationName(e.target.value)}
              placeholder="Acme Security"/>
            <label>Organization slug</label>
            <input type="text" required minLength={3} maxLength={120}
              value={organizationSlug} onChange={e => setOrganizationSlug(e.target.value)}
              placeholder="acme-security"/>
          </>}
          <label>Email address</label>
          <input type="email" required value={email} onChange={e => setEmail(e.target.value)} placeholder="you@company.com"/>
          <label>Password</label>
          <input type="password" required minLength={isRegistering ? 12 : undefined}
            value={password} onChange={e => setPassword(e.target.value)}
            placeholder={isRegistering ? "At least 12 characters" : "Your password"}/>
          {authError && <div className="alert error">{authError}</div>}
          <button className="primary full" disabled={loading}>
            {loading ? (isRegistering ? "Creating account…" : "Signing in…") : (isRegistering ? "Create account" : "Sign in")}
            <ChevronRight size={17}/>
          </button>
        </form>
        <div style={{textAlign:"center", marginTop:18, fontSize:13}}>
          <span className="muted">
            {isRegistering ? "Already have an account? " : "New to APIShield? "}
          </span>
          <button type="button"
            onClick={() => { setIsRegistering(!isRegistering); setAuthError(""); }}
            style={{background:"none", border:0, color:"#83a8ff", cursor:"pointer", font:"inherit", fontWeight:600}}>
            {isRegistering ? "Sign in" : "Create account"}
          </button>
        </div>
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
    ["analysis", "Security analysis", FileSearch],
    ["regression", "Regression report", Activity],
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
        <nav>{nav.map(([id, label, Icon]) => <button key={id} className={`nav-item ${page === id ? "active" : ""}`} onClick={() => {
          setPage(id);
          setMobileOpen(false);
          if (id === "analysis") loadSecurityAnalysis();
        }}><Icon size={18}/>{label}{page === id && <span className="nav-indicator"/>}</button>)}</nav>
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
              <div className="panel-icon"><Server/></div>
              <h2>Choose your project</h2>
              <p>Select an existing project or create a new one.</p>

              {organizationsLoading ? (
                <p className="hint">Loading organizations...</p>
              ) : organizations.length === 0 ? (
                <p className="hint">No organization found for this account.</p>
              ) : (
                <>
                  <label className="field-label" htmlFor="organization-select">Organization</label>
                  <select
                    id="organization-select"
                    value={selectedOrganization}
                    onChange={e => {
                      setSelectedOrganization(e.target.value);
                      localStorage.setItem("apishield_organization", e.target.value);
                    }}
                  >
                    {organizations.map(org => (
                      <option key={org.id} value={org.id}>{org.name}</option>
                    ))}
                  </select>

                  <label className="field-label" htmlFor="project-select">Existing projects</label>
                  <select
                    id="project-select"
                    value=""
                    onChange={e => chooseProject(e.target.value, selectedOrganization)}
                  >
                    <option value="">Select a project...</option>
                    {(organizations.find(o => String(o.id) === selectedOrganization)?.projects || []).map(project => (
                      <option key={project.id} value={project.id}>{project.name} (#{project.id})</option>
                    ))}
                  </select>

                  <div className="project-create-divider">OR CREATE A PROJECT</div>
                  <form onSubmit={createProject} className="inline-form">
                    <input
                      value={newProjectName}
                      onChange={e => setNewProjectName(e.target.value)}
                      placeholder="New project name"
                      minLength={2}
                      maxLength={120}
                      required
                    />
                    <button className="primary" disabled={busy || newProjectName.trim().length < 2}>
                      <Plus size={16}/> Create project
                    </button>
                  </form>
                </>
              )}
              <button className="secondary" onClick={loadOrganizations} disabled={organizationsLoading}>
                <RefreshCw size={15}/> Refresh organizations
              </button>
            </section>
          ) : (
            <>
              <div className="project-bar">
                <div><span className="project-dot"/> ACTIVE PROJECT <strong>#{projectId}</strong></div>
                <button onClick={() => {
                  localStorage.removeItem("apishield_project");
                  setProjectId("");
                  setProjectInput("");
                  setMessage("");
                  loadOrganizations();
                }} className="text-button">Change project</button>
              </div>
              {message && <div className="alert success"><CheckCircle2 size={17}/>{message}<button onClick={() => setMessage("")}><X size={15}/></button></div>}
              {error && <div className="alert error"><AlertTriangle size={17}/>{error}<button onClick={() => setError("")}><X size={15}/></button></div>}

              {page === "overview" && <>
                <div className="stats-grid">{stats.map(s => <div className="stat-card" key={s.label}><div className={`stat-icon ${s.tone}`}><s.icon size={19}/></div><div className="stat-label">{s.label}</div><div className="stat-value">{s.value}</div><div className="stat-foot">Project #{projectId}</div></div>)}</div>
                <div className="dashboard-grid">
                  <section className="panel"><div className="panel-head"><div><h2>Recent verification runs</h2><p>Latest security verification activity</p></div><button className="text-button" onClick={() => setPage("verification")}>View all <ChevronRight size={14}/></button></div>
                    {runs.length ? <div className="table-wrap"><table><thead><tr><th>RUN</th><th>STATUS</th><th>POLICIES</th><th>DATE</th></tr></thead><tbody>{runs.slice(0,5).map(r=><tr key={r.id} onClick={() => loadVerificationRun(r.id)} style={{cursor: "pointer"}}><td className="mono">#{r.id}</td><td><span className={`pill ${r.status.toLowerCase()}`}>{r.status}</span></td><td>{r.total}</td><td>{r.created_at ? new Date(r.created_at).toLocaleString() : "—"}</td></tr>)}</tbody></table></div> : <Empty icon={Activity} title="No verification runs yet" text="Run your first policy verification to see results here."/>}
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
                  <form onSubmit={importContract}><textarea className="code-input" value={contract} onChange={e => setContract(e.target.value)} placeholder="Paste your OpenAPI JSON or YAML specification here." required/><div className="form-footer"><span className="hint">Maximum size: 1 MB · OpenAPI 3.0 / 3.1</span><button className="primary" disabled={busy || !contract.trim()}><Upload size={16}/> Import contract</button></div></form>
                </section>
                <section className="panel"><div className="panel-head"><div><h2>Contract history</h2><p>Previously imported API versions</p></div><button className="secondary" onClick={loadRegression} disabled={busy || regressionLoading}>{regressionLoading ? "Analyzing…" : "Analyze regression"} <Activity size={15}/></button></div>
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

              {page === "regression" && <>
                <section className="panel">
                  <div className="panel-head">
                    <div>
                      <div className="eyebrow">RUNTIME VERIFICATION HISTORY</div>
                      <h2>Verification-run regression</h2>
                      <p>Compare the latest two verification runs and identify policy status changes.</p>
                    </div>
                    <button className="primary" onClick={loadVerificationRegression} disabled={regressionLoading || !projectId}>
                      <RefreshCw size={14}/>{regressionLoading ? "Analyzing…" : "Analyze verification runs"}
                    </button>
                    <button className="secondary" onClick={loadVerificationHistory} disabled={regressionLoading || !projectId}>
                      <Activity size={14}/>Load run history
                    </button>
                  </div>
                  {verificationHistory && (
                    <div className="panel">
                      <h3>Verification history ({verificationHistory.count} runs)</h3>
                      {!verificationHistory.runs?.length ? (
                        <p className="subtext">No verification runs recorded yet.</p>
                      ) : (
                        <div className="table-wrap">
                          <table>
                            <thead><tr><th>RUN</th><th>STATUS</th><th>TOTAL</th><th>PASSED</th><th>FAILED</th><th>UNVERIFIED</th><th>CREATED</th></tr></thead>
                            <tbody>{verificationHistory.runs.map((run) => (
                              <tr key={run.id}>
                                <td>#{run.id}</td><td>{run.status}</td><td>{run.total}</td>
                                <td>{run.passed}</td><td>{run.failed}</td><td>{run.unverified}</td>
                                <td>{new Date(run.created_at).toLocaleString()}</td>
                              </tr>
                            ))}</tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}
                  {!verificationRegression ? (
                    <Empty icon={Activity} title="No verification comparison loaded" text="Run verification at least twice, then analyze the results."/>
                  ) : (() => {
                    const data = verificationRegression;
                    const summary = data.summary || {};
                    const categories = [
                      ["regressions", "Regressions"],
                      ["recoveries", "Recoveries"],
                      ["persistent_failures", "Persistent failures"],
                      ["new_failures", "New failures"],
                      ["new_unverified", "New unverified"],
                    ];
                    return <>
                      <p className="subtext">
                        Run #{data.previous_run.id} → #{data.current_run.id}
                      </p>
                      <div className="regression-stats">
                        {categories.map(([key, label]) => (
                          <div className="regression-stat" key={key}>
                            <span>{label}</span>
                            <strong>{summary[key] ?? 0}</strong>
                          </div>
                        ))}
                      </div>
                      {categories.map(([key, label]) => {
                        const items = data[key] || [];
                        return items.length ? (
                          <div className="panel" key={key}>
                            <h3>{label} ({items.length})</h3>
                            <div className="table-wrap">
                              <table>
                                <thead><tr><th>POLICY</th><th>PREVIOUS</th><th>CURRENT</th><th>REASON</th></tr></thead>
                                <tbody>{items.map((item, index) => (
                                  <tr key={item.policy_uid || index}>
                                    <td><strong>{item.policy_name || "Unnamed policy"}</strong></td>
                                    <td>{item.previous_status || "NEW"}</td>
                                    <td>{item.current_status}</td>
                                    <td>{item.reason || "No reason supplied"}</td>
                                  </tr>
                                ))}</tbody>
                              </table>
                            </div>
                          </div>
                        ) : null;
                      })}
                      {categories.every(([key]) => !(data[key] || []).length) && (
                        <Empty icon={CheckCircle2} title="No policy status changes" text="No regression findings were detected between these runs."/>
                      )}
                    </>;
                  })()}
                </section>

                <section className="panel regression-toolbar">
                  <div>
                    <div className="eyebrow">POLICY-AWARE CONTRACT COMPARISON</div>
                    <h2>Contract regression report</h2>
                    <p>Review changes between the two latest imported OpenAPI versions and assess their potential policy impact.</p>
                  </div>
                  <div className="regression-actions">
                    <button className="secondary" onClick={loadRegression} disabled={regressionLoading}>
                      <RefreshCw size={14}/>{regressionLoading ? "Analyzing…" : "Re-analyze"}
                    </button>
                    <button className="primary" onClick={downloadRegression} disabled={!regressionData}>
                      <Download size={15}/> Export JSON
                    </button>
                  </div>
                </section>

                {!regressionData ? (
                  <section className="panel">
                    <Empty icon={Activity} title="No regression report loaded" text="Import at least two contract versions, then run regression analysis."/>
                  </section>
                ) : (() => {
                  const comparison = regressionData.comparison || {};
                  const summary = comparison.summary || {};
                  const counts = regressionData.regression_summary || {};
                  const inventory = regressionData.policy_inventory || [];
                  const findings = regressionData.regression_findings || [];
                  const verification = regressionData.verification || {};
                  const severity = value => String(value || "info").toLowerCase();
                  const changeLabel = value => ({
                    endpoint_removed: "Endpoint removed",
                    security_requirement_changed: "Security requirement changed",
                    parameters_changed: "Parameters changed",
                    new_endpoint_without_documented_security: "New endpoint without documented security",
                  }[value] || String(value || "Contract change").replaceAll("_", " "));

                  const changes = [
                    ...(comparison.added_endpoints || []).map(item => ({...item, type: "added"})),
                    ...(comparison.removed_endpoints || []).map(item => ({...item, type: "removed"})),
                  ];

                  return <>
                    <div className="regression-meta">
                      <span>Previous: <strong>v{regressionData.previous_version}</strong></span>
                      <ChevronRight size={14}/>
                      <span>Current: <strong>v{regressionData.current_version}</strong></span>
                      <span className="regression-meta-count">{comparison.previous_endpoint_count ?? 0} → {comparison.current_endpoint_count ?? 0} endpoints</span>
                    </div>

                    <div className="regression-stats">
                      {[
                        ["Total findings", counts.findings ?? findings.length],
                        ["High severity", counts.high ?? 0],
                        ["Medium severity", counts.medium ?? 0],
                        ["Review required", counts.requires_review ?? findings.length],
                      ].map(([label, value]) => (
                        <section className="panel regression-stat" key={label}>
                          <div className="stat-label">{label}</div>
                          <strong>{value}</strong>
                        </section>
                      ))}
                    </div>

                    <section className="panel">
                      <div className="panel-head"><div><h2>Contract change summary</h2><p>Structural differences between imported versions.</p></div></div>
                      <div className="regression-change-grid">
                        {[
                          ["Added endpoints", summary.added ?? 0],
                          ["Removed endpoints", summary.removed ?? 0],
                          ["Security changes", summary.security_changed ?? 0],
                          ["Parameter changes", summary.parameters_changed ?? 0],
                        ].map(([label, value]) => (
                          <div className="regression-change" key={label}><span>{label}</span><strong>{value}</strong></div>
                        ))}
                      </div>
                      {changes.length > 0 && <div className="table-wrap regression-table">
                        <table>
                          <thead><tr><th>CHANGE</th><th>METHOD</th><th>ENDPOINT</th></tr></thead>
                          <tbody>{changes.map((item, i) => (
                            <tr key={`${item.method}-${item.path}-${i}`}>
                              <td><span className={`pill ${item.type === "added" ? "pass" : "unknown"}`}>{item.type.toUpperCase()}</span></td>
                              <td><span className={`method-tag ${String(item.method || "get").toLowerCase()}`}>{item.method}</span></td>
                              <td className="mono">{item.path}</td>
                            </tr>
                          ))}</tbody>
                        </table>
                      </div>}
                      {!changes.length && <p className="regression-empty-note">No endpoint additions or removals were detected.</p>}
                    </section>

                    <section className="panel">
                      <div className="panel-head"><div><h2>Regression findings</h2><p>{findings.length} review signals. Select a finding for details.</p></div></div>
                      {findings.length ? <div className="findings-list">
                        {findings.map((finding, i) => {
                          const id = `${finding.method}-${finding.path}-${finding.change}-${i}`;
                          const open = expandedRegression === id;
                          const level = severity(finding.severity);
                          return <article className={`finding-item ${open ? "expanded" : ""}`} key={id}>
                            <button className="finding-trigger" onClick={() => setExpandedRegression(open ? null : id)}>
                              <span className={`finding-severity ${level}`}>{level.toUpperCase()}</span>
                              <span className="finding-main"><strong>{changeLabel(finding.change)}</strong><small className="mono">{finding.method} {finding.path}</small></span>
                              <span className="finding-type">{finding.requires_review ? "REVIEW REQUIRED" : "INFORMATION"}</span>
                              <ChevronRight size={17} className={open ? "finding-chevron open" : "finding-chevron"}/>
                            </button>
                            {open && <div className="finding-details">
                              <p>This is a contract-change review signal, not a confirmed vulnerability.</p>
                              <div className="regression-finding-meta">
                                <div><label>POLICY VERIFICATION</label><strong className="warning-text">{finding.policy_verification || "UNVERIFIED"}</strong></div>
                                <div><label>REVIEW STATUS</label><strong>{finding.requires_review ? "Required" : "Not required"}</strong></div>
                              </div>
                              <p>Available policy types: {(finding.available_policy_types || []).join(", ").replaceAll("_", " ") || "None"}</p>
                            </div>}
                          </article>;
                        })}
                      </div> : <Empty icon={CheckCircle2} title="No regression findings" text="No review signals were generated. This does not establish live API security."/>}
                    </section>

                    <section className="panel">
                      <div className="panel-head"><div><h2>Saved policy inventory</h2><p>Configuration readiness is not runtime verification.</p></div></div>
                      <div className="regression-policy-summary">
                        <div><span>Total</span><strong>{regressionData.policy_summary?.total ?? inventory.length}</strong></div>
                        <div><span>Enabled</span><strong>{regressionData.policy_summary?.enabled ?? 0}</strong></div>
                        <div><span>Valid configuration</span><strong>{regressionData.policy_summary?.configuration_valid ?? 0}</strong></div>
                        <div><span>Runtime verified</span><strong>0</strong></div>
                      </div>
                      {inventory.length ? <div className="table-wrap">
                        <table>
                          <thead><tr><th>POLICY</th><th>TYPE</th><th>STATE</th><th>CONFIGURATION</th><th>ASSESSMENT</th></tr></thead>
                          <tbody>{inventory.map((policy, i) => (
                            <tr key={policy.policy_id || i}>
                              <td><strong>{policy.name || "Unnamed policy"}</strong></td>
                              <td>{String(policy.policy_type || "unknown").replaceAll("_", " ")}</td>
                              <td><span className={`pill ${policy.enabled ? "pass" : "unknown"}`}>{policy.enabled ? "ENABLED" : "DISABLED"}</span></td>
                              <td><span className={`pill ${policy.configuration_valid ? "pass" : "unknown"}`}>{policy.configuration_valid ? "VALID" : "INVALID"}</span></td>
                              <td><span className="pill unverified">{policy.status || "UNVERIFIED"}</span><div className="subtext">{policy.reason}</div></td>
                            </tr>
                          ))}</tbody>
                        </table>
                      </div> : <Empty icon={ShieldCheck} title="No saved policies" text="Create policies to include them in future assessments."/>}
                    </section>

                    <section className="panel regression-transparency">
                      <strong>Verification transparency</strong>
                      <p>Contract comparison performed: {verification.contract_comparison_performed ? "Yes" : "No"}.</p>
                      <p>Saved policies loaded: {verification.saved_policies_loaded ? "Yes" : "No"}.</p>
                      <p>Runtime policy evaluation: <strong>No</strong>. Live API testing: <strong>No</strong>.</p>
                      <p>UNVERIFIED does not mean PASS or FAIL. Findings require human review.</p>
                    </section>
                  </>;
                })()}
              </>}

              {page === "analysis" && <>
                <section className="panel analysis-toolbar">
                  <div>
                    <div className="eyebrow">STATIC CONTRACT ASSESSMENT</div>
                    <h2>OpenAPI security analysis</h2>
                    <p>Select an imported contract version to inspect its findings.</p>
                  </div>
                  <div className="analysis-controls">
                    <select
                      value={analysisVersion}
                      onChange={e => loadSecurityAnalysis(e.target.value)}
                      disabled={analysisLoading || !contracts.length}
                      aria-label="Contract version"
                    >
                      {contracts.map(c => (
                        <option key={c.id} value={String(c.version)}>
                          Version {c.version} · {c.title || "Untitled API"}
                        </option>
                      ))}
                    </select>
                    <button className="secondary" onClick={() => loadSecurityAnalysis()} disabled={analysisLoading}>
                      <RefreshCw size={14} className={analysisLoading ? "spin" : ""}/>
                      Analyze
                    </button>
                    <button className="primary" onClick={downloadAnalysis} disabled={!analysisData}>
                      <Download size={15}/> Export JSON
                    </button>
                  </div>
                </section>

                {!contracts.length ? (
                  <section className="panel">
                    <Empty icon={FileCode2} title="No contract available" text="Import an OpenAPI specification in API contracts first."/>
                  </section>
                ) : analysisLoading && !analysisData ? (
                  <section className="panel"><Empty icon={Activity} title="Loading analysis" text="Retrieving the saved security report…"/></section>
                ) : analysisData?.security_analysis ? (() => {
                  const a = analysisData.security_analysis;
                  const issues = a.issues || [];
                  const endpoints = a.endpoints || [];
                  const counts = a.severity_counts || {};
                  const risk = String(a.risk_level || "informational").toLowerCase();
                  const score = Number(a.risk_score || 0);
                  const visibleIssues = findingFilter === "all"
                    ? issues
                    : issues.filter(i =>
                        String(i.risk_level || i.severity || "info").toLowerCase() === findingFilter
                      );
                  const severityOrder = ["critical", "high", "medium", "low", "info", "warning", "error"];
                  const severityValue = value => String(value || "info").toLowerCase();
                  const severityLabel = value => severityValue(value).toUpperCase();

                  return <>
                    <div className="analysis-meta">
                      <span><FileCode2 size={14}/> {analysisData.title || "Untitled API"}</span>
                      <span>OpenAPI {analysisData.openapi_version}</span>
                      <span>Version {analysisData.version}</span>
                      <span>{a.analyzer_version || "Analyzer"} </span>
                    </div>

                    <div className="analysis-summary-grid">
                      <section className="panel risk-card">
                        <div className="stat-label">HEURISTIC RISK SCORE</div>
                        <div className="risk-score-row">
                          <strong>{score}<small>/100</small></strong>
                          <span className={`risk-pill ${risk}`}>{risk.toUpperCase()}</span>
                        </div>
                        <div className="risk-track">
                          <div className={`risk-fill ${risk}`} style={{width: `${Math.min(100, Math.max(0, score))}%`}}/>
                        </div>
                        <p>Weighted static-analysis score. Not a probability of compromise.</p>
                      </section>
                      <section className="panel analysis-metric">
                        <div className="stat-icon purple"><FileSearch size={19}/></div>
                        <div className="stat-label">TOTAL FINDINGS</div>
                        <strong>{a.issue_count ?? issues.length}</strong>
                        <small>Contract-level observations</small>
                      </section>
                      <section className="panel analysis-metric">
                        <div className="stat-icon blue"><Server size={19}/></div>
                        <div className="stat-label">ENDPOINTS</div>
                        <strong>{a.endpoint_count ?? endpoints.length}</strong>
                        <small>Analyzed operations</small>
                      </section>
                      <section className="panel analysis-metric">
                        <div className="stat-icon green"><KeyRound size={19}/></div>
                        <div className="stat-label">SECURITY SCHEMES</div>
                        <strong>{a.scheme_count ?? (a.schemes || []).length}</strong>
                        <small>Declared schemes</small>
                      </section>
                    </div>

                    <div className="severity-grid">
                      {[
                        ["critical", "Critical", "critical"],
                        ["high", "High", "high"],
                        ["medium", "Medium", "medium"],
                        ["low", "Low", "low"],
                        ["info", "Informational", "info"],
                      ].map(([key, label, cls]) => (
                        <button
                          key={key}
                          className={`severity-card ${cls} ${findingFilter === key ? "selected" : ""}`}
                          onClick={() => setFindingFilter(findingFilter === key ? "all" : key)}
                        >
                          <span>{label}</span>
                          <strong>{counts[key] ?? issues.filter(i => severityValue(i.risk_level || i.severity) === key).length}</strong>
                        </button>
                      ))}
                    </div>

                    <section className="panel">
                      <div className="panel-head">
                        <div>
                          <h2>Security findings</h2>
                          <p>{visibleIssues.length} findings displayed · Select a finding for evidence and remediation.</p>
                        </div>
                        <button className="text-button" onClick={() => setFindingFilter("all")}>
                          <Filter size={13}/> Clear filter
                        </button>
                      </div>

                      {visibleIssues.length ? (
                        <div className="findings-list">
                          {visibleIssues.map((issue, index) => {
                            const id = `${analysisVersion}-${index}-${issue.type || "finding"}`;
                            const open = expandedFinding === id;
                            const level = severityValue(issue.risk_level || issue.severity);
                            return (
                              <article className={`finding-item ${open ? "expanded" : ""}`} key={id}>
                                <button className="finding-trigger" onClick={() => setExpandedFinding(open ? null : id)}>
                                  <span className={`finding-severity ${level}`}>{severityLabel(level)}</span>
                                  <span className="finding-main">
                                    <strong>{issue.title || issue.type || "Security finding"}</strong>
                                    <small className="mono">{issue.method ? `${issue.method} ` : ""}{issue.path || "Global configuration"}</small>
                                  </span>
                                  <span className="finding-type">{issue.type || "finding"}</span>
                                  <ChevronRight size={17} className={open ? "finding-chevron open" : "finding-chevron"}/>
                                </button>
                                {open && (
                                  <div className="finding-details">
                                    <p>{issue.message || "No additional description provided."}</p>
                                    <div className="finding-detail-grid">
                                      <div>
                                        <label>EVIDENCE</label>
                                        <pre>{JSON.stringify(issue.evidence ?? {}, null, 2)}</pre>
                                      </div>
                                      <div>
                                        <label>RECOMMENDATION</label>
                                        <p>{issue.recommendation || "Review this finding and define an appropriate security control."}</p>
                                      </div>
                                    </div>
                                    {issue.scheme && <div className="finding-extra">Security scheme: <code>{issue.scheme}</code></div>}
                                    <div className="finding-extra">Source: {issue.source || "OpenAPI contract analysis"} · Runtime verified: <strong>No</strong></div>
                                  </div>
                                )}
                              </article>
                            );
                          })}
                        </div>
                      ) : (
                        <Empty icon={ShieldCheck} title={findingFilter === "all" ? "No findings reported" : "No findings at this severity"} text="There are no matching findings in this contract analysis."/>
                      )}
                    </section>

                    <section className="panel">
                      <div className="panel-head">
                        <div><h2>Endpoint security overview</h2><p>Declared security status for each OpenAPI operation.</p></div>
                      </div>
                      {endpoints.length ? (
                        <div className="table-wrap">
                          <table>
                            <thead><tr><th>METHOD</th><th>PATH</th><th>OPERATION</th><th>SECURITY STATUS</th></tr></thead>
                            <tbody>
                              {endpoints.map((ep, index) => {
                                const status = String(ep.security_status || ep.status || "unknown").toLowerCase();
                                return <tr key={`${ep.method}-${ep.path}-${index}`}>
                                  <td><span className={`method-tag ${String(ep.method || "get").toLowerCase()}`}>{String(ep.method || "—").toUpperCase()}</span></td>
                                  <td className="mono">{ep.path || "—"}</td>
                                  <td>{ep.operation_id || ep.summary || "—"}</td>
                                  <td><span className={`pill ${status === "protected" ? "pass" : status === "explicitly_public" ? "unknown" : "unverified"}`}>{status.replaceAll("_", " ").toUpperCase()}</span></td>
                                </tr>;
                              })}
                            </tbody>
                          </table>
                        </div>
                      ) : <Empty icon={Server} title="No endpoint details" text="This analysis did not return endpoint-level data."/>}
                    </section>

                    <div className="disclaimer">
                      <AlertTriangle size={16}/>
                      <span>
                        <strong>Static analysis only.</strong> This report evaluates the OpenAPI contract and its declared configuration. It does not send requests, verify deployed controls, establish exploitability, or prove that the live API is secure. Runtime verified: No.
                      </span>
                    </div>
                  </>;
                })() : (
                  <section className="panel">
                    <Empty icon={FileSearch} title="Select a contract version" text="Choose an imported version above to load its security analysis."/>
                  </section>
                )}
              </>}

              {page === "verification" && <>
                <section className="panel context-panel">
                  <div className="panel-head">
                    <div>
                      <h2>Verification test contexts</h2>
                      <p>Provide synthetic values for each saved security policy.</p>
                    </div>
                    <button
                      className="text-button"
                      type="button"
                      onClick={() => setVerificationContexts({})}
                    >
                      Clear inputs
                    </button>
                  </div>

                  {!policies.length ? (
                    <Empty
                      icon={ShieldCheck}
                      title="No security policies"
                      text="Create a security policy before running verification."
                    />
                  ) : (
                    <div className="context-list">
                      {policies.map(policy => {
                        const fields = verificationFields(policy);

                        return (
                          <div className="context-card" key={policy.policy_uid}>
                            <div className="context-card-head">
                              <div>
                                <strong>{policy.name}</strong>
                                <span className="context-type">{policy.policy_type.replaceAll("_", " ")}</span>
                              </div>
                              <span className={`pill ${policy.enabled ? "pass" : "unknown"}`}>
                                {policy.enabled ? "ENABLED" : "DISABLED"}
                              </span>
                            </div>

                            {!policy.enabled ? (
                              <p className="context-hint">Disabled policies remain UNVERIFIED.</p>
                            ) : (
                              <>
                                <div className="context-fields">
                                  {fields.map(field => (
                                    <label className="context-field" key={field.key}>
                                      <span>{field.label}</span>
                                      <input
                                        type="text"
                                        value={verificationContexts[policy.policy_uid]?.[field.key] || ""}
                                        placeholder={field.placeholder}
                                        onChange={e => setVerificationContexts(current => ({
                                          ...current,
                                          [policy.policy_uid]: {
                                            ...(current[policy.policy_uid] || {}),
                                            [field.key]: e.target.value,
                                          },
                                        }))}
                                      />
                                      {field.help && <small>{field.help}</small>}
                                    </label>
                                  ))}
                                </div>
                                <p className="context-hint">
                                  {fields.length ? "Leave a field blank to receive UNVERIFIED for incomplete context." : "No supported context fields for this policy type."}
                                </p>
                              </>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>

                <section className="panel runtime-panel">
                  <div className="panel-head">
                    <div>
                      <h2>Local runtime verification</h2>
                      <p>Test imported OpenAPI GET endpoints against your own local server.</p>
                    </div>
                  </div>
                  <label className="runtime-field">
                    <span>Local API base URL</span>
                    <input
                      type="url"
                      value={runtimeBaseUrl}
                      onChange={e => setRuntimeBaseUrl(e.target.value)}
                      placeholder="http://127.0.0.1:8000"
                    />
                  </label>
                  <p className="runtime-hint">
                    Only localhost or a loopback IP is accepted. HTTP only. No external hosts.
                    Leave blank to run policy context simulation only.
                  </p>
                </section>

                <section className="panel verify-banner"><div><div className="eyebrow">POLICY VERIFICATION</div><h2>Evaluate your security controls</h2><p>Evaluate saved policies and optionally test GET endpoints on your own local API server.</p></div><button className="primary" onClick={runVerification} disabled={busy}><Activity size={17}/>{busy ? "Running…" : "Run verification"}</button></section>
                {lastVerification?.runtime && (
                  <section className="panel">
                    <div className="panel-head">
                      <div>
                        <h2>Runtime verification report</h2>
                        <p>
                          {lastVerification.live_api_test_performed
                            ? "Local HTTP requests were attempted."
                            : "No live API requests were performed."}
                        </p>
                      </div>
                      <span className={`pill ${lastVerification.runtime.status.toLowerCase()}`}>
                        {lastVerification.runtime.status}
                      </span>
                    </div>

                    {lastVerification.runtime.error && (
                      <div className="alert error">
                        {lastVerification.runtime.error}
                      </div>
                    )}

                    <div className="stats-grid compact">
                      <div className="stat-card">
                        <div className="stat-label">Endpoints checked</div>
                        <div className="stat-value">{lastVerification.runtime.total}</div>
                      </div>
                      <div className="stat-card">
                        <div className="stat-label">Passed</div>
                        <div className="stat-value success-text">{lastVerification.runtime.passed}</div>
                      </div>
                      <div className="stat-card">
                        <div className="stat-label">Failed</div>
                        <div className="stat-value danger-text">{lastVerification.runtime.failed}</div>
                      </div>
                      <div className="stat-card">
                        <div className="stat-label">Unverified</div>
                        <div className="stat-value warning-text">{lastVerification.runtime.unverified}</div>
                      </div>
                    </div>

                    {lastVerification.runtime.results?.length > 0 ? (
                      <div className="runtime-results">
                        {lastVerification.runtime.results.map((item, index) => (
                          <div className="runtime-result" key={`${item.path}-${index}`}>
                            <div>
                              <strong className="mono">{item.method} {item.path}</strong>
                              <small>{item.reason}</small>
                              <small>
                                HTTP {item.http_status ?? "—"}
                                {" · "}
                                {item.response_time_ms != null
                                  ? `${item.response_time_ms} ms`
                                  : "No response time"}
                                {" · "}
                                {item.response_bytes != null
                                  ? `${item.response_bytes} bytes`
                                  : "No response body"}
                              </small>
                            </div>
                            <span className={`pill ${item.status.toLowerCase()}`}>
                              {item.status}
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="runtime-hint">No endpoint results are available.</p>
                    )}
                  </section>
                )}

                <div className="stats-grid compact"><div className="stat-card"><div className="stat-label">Total policies</div><div className="stat-value">{runs[0]?.total ?? "—"}</div></div><div className="stat-card"><div className="stat-label">Passed</div><div className="stat-value success-text">{runs[0]?.passed ?? "—"}</div></div><div className="stat-card"><div className="stat-label">Failed</div><div className="stat-value danger-text">{runs[0]?.failed ?? "—"}</div></div><div className="stat-card"><div className="stat-label">Unverified</div><div className="stat-value warning-text">{runs[0]?.unverified ?? "—"}</div></div></div>
                <section className="panel"><div className="panel-head"><div><h2>Verification history</h2><p>Persisted verification runs and summaries</p></div></div>
                  {runs.length ? <div className="table-wrap"><table><thead><tr><th>RUN</th><th>STATUS</th><th>TOTAL</th><th>PASSED</th><th>FAILED</th><th>UNVERIFIED</th><th>DATE</th></tr></thead><tbody>{runs.map(r=><tr key={r.id} onClick={() => loadVerificationRun(r.id)} style={{cursor: "pointer"}}><td className="mono">#{r.id}</td><td><span className={`pill ${r.status.toLowerCase()}`}>{r.status}</span></td><td>{r.total}</td><td className="success-text">{r.passed}</td><td className="danger-text">{r.failed}</td><td className="warning-text">{r.unverified}</td><td>{r.created_at ? new Date(r.created_at).toLocaleString() : "—"}</td></tr>)}</tbody></table></div> : <Empty icon={Activity} title="No verification history" text="Start a verification run to generate your first report."/>}
                </section>
                {selectedRun && (
                  <section className="panel">
                    <div className="panel-head">
                      <div>
                        <h2>Verification run #{selectedRun.run_id}</h2>
                        <p>Individual policy evaluation results</p>
                      </div>
                      <div className="panel-actions">
                        <button className="secondary" onClick={downloadVerificationReport}><Download size={15}/> Export JSON</button>
                        <button className="secondary" onClick={downloadVerificationPDF}><Download size={15}/> Export PDF</button>
                        <button className="secondary" onClick={() => setSelectedRun(null)}>Close</button>
                      </div>
                    </div>
                    {selectedRun.results?.map((item, index) => (
                      <div className="runtime-result" key={`${item.policy_uid}-${index}`}>
                        <div>
                          <strong>{item.policy_name}</strong>
                          <small>{item.policy_type} · {item.policy_uid}</small>
                          <small>{item.reason || "No reason provided."}</small>
                          {item.evidence != null && (
                            <pre className="mono">{JSON.stringify(item.evidence, null, 2)}</pre>
                          )}
                        </div>
                        <span className={`pill ${item.status.toLowerCase()}`}>{item.status}</span>
                      </div>
                    ))}
                  </section>
                )}
                <div className="disclaimer"><AlertTriangle size={16}/><span>Policy results evaluate supplied simulation contexts. Runtime checks test local endpoint availability and HTTP responses; they do not establish API security.</span></div>
              </>}
            </>
          )}
          <footer><span>© 2026 APIShield</span><span>API Security Verification Platform</span><a href={`${API}/docs`} target="_blank" rel="noreferrer">API documentation <ExternalLink size={12}/></a></footer>
        </div>
      </main>
    </div>
  );
}


function LandingPage() {
  return (
    <div className="landing">
      <header className="landing-nav">
        <a className="landing-brand" href="/">
          <span className="landing-logo">A</span>
          APIShield
        </a>
        <nav>
          <a href="#features">Features</a>
          <a href="#workflow">How it works</a>
          <a href="#security">Security</a>
          <a href="https://github.com/Behzod565/APIShield" target="_blank" rel="noreferrer">GitHub ↗</a>
        </nav>
        <a className="landing-nav-cta" href="/app">Open dashboard ↗</a>
      </header>

      <main>
        <section className="landing-hero">
          <div className="landing-glow" />
          <div className="landing-hero-copy">
            <div className="landing-kicker"><span /> API SECURITY VERIFICATION</div>
            <h1>Make API authorization <span>verifiable.</span></h1>
            <p className="landing-lead">
              Analyze API contracts, define authorization policies, and detect
              security regressions across multi-tenant REST APIs.
            </p>
            <div className="landing-actions">
              <a className="landing-primary" href="/app">Open APIShield <span>↗</span></a>
              <a className="landing-secondary" href="#features">Explore capabilities ↓</a>
            </div>
            <div className="landing-proof">
              <span><i /> OpenAPI analysis</span>
              <span><i /> Policy verification</span>
              <span><i /> Regression tracking</span>
            </div>
          </div>

          <div className="landing-preview">
            <div className="preview-top">
              <div><span className="preview-dot" /><span className="preview-dot" /><span className="preview-dot" /></div>
              <span>APISHIELD / VERIFICATION</span>
              <span className="preview-live">● LOCAL</span>
            </div>
            <div className="preview-body">
              <div className="preview-heading">
                <div><small>SECURITY OVERVIEW</small><h3>Verification workspace</h3></div>
                <span className="preview-tag">POLICY ENGINE</span>
              </div>
              <div className="preview-metrics">
                <div><small>POLICIES</small><strong>—</strong><span>Awaiting run</span></div>
                <div><small>PROJECTS</small><strong>—</strong><span>Workspace data</span></div>
                <div><small>REGRESSIONS</small><strong>—</strong><span>Run comparison</span></div>
              </div>
              <div className="preview-section">
                <div className="preview-section-head"><strong>Verification pipeline</strong><span>WORKFLOW</span></div>
                <div className="preview-step"><b>01</b><span><strong>API contract</strong><small>Import an OpenAPI specification</small></span><em>INPUT</em></div>
                <div className="preview-step"><b>02</b><span><strong>Authorization policies</strong><small>Define expected access behavior</small></span><em>POLICY</em></div>
                <div className="preview-step"><b>03</b><span><strong>Verification</strong><small>Evaluate contexts and compare runs</small></span><em>ANALYSIS</em></div>
              </div>
              <div className="preview-bottom"><span>● Verification workspace</span><span>APIShield v0.1</span></div>
            </div>
          </div>
        </section>

        <section className="landing-intro" id="features">
          <div className="landing-section-label">01 / CAPABILITIES</div>
          <div className="landing-section-heading">
            <h2>From API contract<br />to security evidence.</h2>
            <p>Bring authorization logic and API security checks into a structured verification workflow.</p>
          </div>
          <div className="landing-feature-grid">
            <article><span className="feature-number">01</span><div className="feature-symbol">⌘</div><h3>OpenAPI analysis</h3><p>Import API specifications and inspect operations, endpoints, and contract structure.</p></article>
            <article><span className="feature-number">02</span><div className="feature-symbol">◇</div><h3>Authorization policies</h3><p>Define access rules and evaluate expected behavior across supplied simulation contexts.</p></article>
            <article><span className="feature-number">03</span><div className="feature-symbol">◎</div><h3>Tenant isolation</h3><p>Check organization and project access boundaries through dedicated isolation tests.</p></article>
            <article><span className="feature-number">04</span><div className="feature-symbol">↗</div><h3>Regression analysis</h3><p>Review verification history and compare runs to identify changes in policy outcomes.</p></article>
            <article><span className="feature-number">05</span><div className="feature-symbol">⌁</div><h3>Runtime checks</h3><p>Perform controlled local endpoint availability and HTTP response checks.</p></article>
            <article><span className="feature-number">06</span><div className="feature-symbol">▤</div><h3>Security reports</h3><p>Export verification results and assessment reports for review and documentation.</p></article>
          </div>
        </section>

        <section className="landing-workflow" id="workflow">
          <div className="landing-section-label">02 / WORKFLOW</div>
          <h2>A structured way to<br /><span>verify your API.</span></h2>
          <div className="workflow-grid">
            <div><b>01</b><h3>Import</h3><p>Start with an OpenAPI specification for your REST API.</p></div>
            <div><b>02</b><h3>Define</h3><p>Configure authorization policies and expected access behavior.</p></div>
            <div><b>03</b><h3>Verify</h3><p>Evaluate policies using controlled verification contexts.</p></div>
            <div><b>04</b><h3>Review</h3><p>Inspect results, compare previous runs, and export reports.</p></div>
          </div>
        </section>

        <section className="landing-security" id="security">
          <div className="security-mark">⌑</div>
          <div>
            <div className="landing-section-label">03 / RESPONSIBLE VERIFICATION</div>
            <h2>Security checks with<br />defined boundaries.</h2>
            <p>APIShield is designed for controlled verification of APIs you own or are authorized to test. Runtime checks are restricted to local destinations, use GET requests, and apply request limits. Policy simulation and runtime availability checks are not proof that an API is secure.</p>
          </div>
        </section>

        <section className="landing-cta">
          <div className="landing-section-label">START VERIFYING</div>
          <h2>Make your API security<br /><span>easier to inspect.</span></h2>
          <p>Explore the APIShield verification workspace.</p>
          <a className="landing-primary" href="/app">Open APIShield dashboard ↗</a>
        </section>
      </main>

      <footer className="landing-footer">
        <a className="landing-brand" href="/"><span className="landing-logo">A</span> APIShield</a>
        <span>API security verification platform</span>
        <a href="https://github.com/Behzod565/APIShield" target="_blank" rel="noreferrer">GitHub ↗</a>
        <small>© 2026 APIShield</small>
      </footer>
    </div>
  );
}

function Empty({icon: Icon, title, text}) {
  return <div className="empty-state"><div><Icon size={22}/></div><strong>{title}</strong><p>{text}</p></div>;
}

createRoot(document.getElementById("root")).render(window.location.pathname.startsWith("/app") ? <App/> : <LandingPage/>);
