import React, { useState, useEffect, useMemo } from 'react';
import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';
import './App.css';
import AttackSurfaceGraph from './AttackSurfaceGraph';

/**
 * EASEMP — Enterprise Attack Surface & Exposure Management Platform
 * Main React Dashboard Component
 */

// ============================================================
// Helpers
// ============================================================
function riskColor(score) {
  if (score == null || score === '' || score === '-') return 'var(--color-muted)';
  const n = Number(score);
  if (n >= 75) return 'var(--color-critical)';
  if (n >= 50) return 'var(--color-high)';
  if (n >= 25) return 'var(--color-medium)';
  return 'var(--color-low)';
}

function RiskCell({ score }) {
  if (score == null || score === 0 && score !== 0) return <span className="font-mono">-</span>;
  if (score === 0 || score === '-') return <span className="font-mono" style={{ color: 'var(--color-dim)' }}>-</span>;
  return <span className="font-mono" style={{ color: riskColor(score) }}>{score}</span>;
}

function SortIcon({ dir }) {
  if (!dir) return <span className="sort-icon sort-icon-none">⇅</span>;
  return <span className="sort-icon">{dir === 'asc' ? '↑' : '↓'}</span>;
}

// ============================================================
// App
// ============================================================
function App() {
  // ── State ────────────────────────────────────────────────
  const [datasets, setDatasets] = useState([]);
  const [dataset, setDataset] = useState('sample');
  const [summary, setSummary] = useState(null);
  const [assets, setAssets] = useState([]);
  const [services, setServices] = useState([]);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);       // first-load skeleton
  const [switching, setSwitching] = useState(false);  // dataset switch (no skeleton)
  const [error, setError] = useState(null);

  // Findings filter / sort state
  const [activePriorities, setActivePriorities] = useState({ critical: true, high: true, medium: true, low: true });
  const [kevOnly, setKevOnly] = useState(false);
  const [assetFilter, setAssetFilter] = useState('');
  const [textSearch, setTextSearch] = useState('');
  const [findingsSort, setFindingsSort] = useState({ col: 'risk', dir: 'desc' });
  const [findingsShown, setFindingsShown] = useState(25);

  // Coverage filter state
  const [coverageOnlyUnassessed, setCoverageOnlyUnassessed] = useState(false);

  // ── 1. Fetch datasets on mount (runs exactly once) ───────
  useEffect(() => {
    let ignore = false;
    const init = async () => {
      try {
        const res = await fetch('http://127.0.0.1:8000/api/datasets');
        if (!res.ok) throw new Error('datasets failed');
        const data = await res.json();
        if (ignore) return;
        const list = Array.isArray(data) ? data : [];
        setDatasets(list);
        const preferSample = list.find(d => d.name === 'sample' && d.available);
        const firstAvail = list.find(d => d.available);
        const chosen = preferSample ? 'sample' : (firstAvail ? firstAvail.name : '');
        // Only update dataset when the chosen name actually differs
        setDataset(prev => (chosen && prev !== chosen ? chosen : prev));
      } catch (_err) {
        // network error handled
        if (!ignore) {
          setError('Could not connect to backend');
          setLoading(false);
        }
      }
    };
    init();
    return () => { ignore = true; };
  }, []); // exactly []

  // ── 2. Fetch dashboard data when dataset changes ─────────
  useEffect(() => {
    if (!dataset) return; // skip when empty/null
    let ignore = false;

    const isFirst = summary === null;
    if (isFirst) {
      setLoading(true);
    } else {
      setSwitching(true);
    }

    const fetchAll = async () => {
      try {
        const [sumRes, aRes, svcRes, fRes] = await Promise.all([
          fetch(`http://127.0.0.1:8000/api/summary?dataset=${dataset}`),
          fetch(`http://127.0.0.1:8000/api/assets?dataset=${dataset}`),
          fetch(`http://127.0.0.1:8000/api/services?dataset=${dataset}`),
          fetch(`http://127.0.0.1:8000/api/findings?dataset=${dataset}`),
        ]);
        if (!sumRes.ok || !aRes.ok || !svcRes.ok || !fRes.ok) {
          throw new Error('One or more API calls failed');
        }
        const [sumData, aData, svcData, fData] = await Promise.all([
          sumRes.json(), aRes.json(), svcRes.json(), fRes.json()
        ]);
        if (ignore) return;
        setSummary(sumData ?? null);
        setAssets(Array.isArray(aData) ? aData : []);
        setServices(Array.isArray(svcData) ? svcData : []);
        setFindings(Array.isArray(fData) ? fData : []);
        // reset filters when dataset changes
        setActivePriorities({ critical: true, high: true, medium: true, low: true });
        setKevOnly(false);
        setAssetFilter('');
        setTextSearch('');
        setFindingsShown(25);
        setCoverageOnlyUnassessed(false);
      } catch (_err) {
        // network error handled
        if (!ignore) setError('Could not connect to backend');
      } finally {
        if (!ignore) { setLoading(false); setSwitching(false); }
      }
    };

    fetchAll();
    return () => { ignore = true; };
  }, [dataset]); // exactly [dataset] — no other deps

  const handleDownloadReport = () => {
    window.open(`http://127.0.0.1:8000/api/report?dataset=${dataset}`, '_blank');
  };

  // ── Derived data (all hooks unconditionally before early returns) ──
  const safeAssets = assets ?? [];
  const safeServices = services ?? [];
  const safeFindings = findings ?? [];
  const safeDatasets = datasets ?? [];

  const priorityCounts = useMemo(() => ({
    critical: safeFindings.filter(f => (f?.priority ?? '').toLowerCase() === 'critical').length,
    high:     safeFindings.filter(f => (f?.priority ?? '').toLowerCase() === 'high').length,
    medium:   safeFindings.filter(f => (f?.priority ?? '').toLowerCase() === 'medium').length,
    low:      safeFindings.filter(f => (f?.priority ?? '').toLowerCase() === 'low').length,
  }), [safeFindings]);

  const filteredFindings = useMemo(() => {
    let list = safeFindings.filter(f => {
      const p = (f?.priority ?? '').toLowerCase();
      if (!activePriorities[p]) return false;
      if (kevOnly && !f?.known_exploited) return false;
      if (assetFilter && f?.asset !== assetFilter) return false;
      if (textSearch) {
        const q = textSearch.toLowerCase();
        if (!(f?.cve_id ?? '').toLowerCase().includes(q) &&
            !(f?.product ?? '').toLowerCase().includes(q)) return false;
      }
      return true;
    });

    list = [...list].sort((a, b) => {
      let va, vb;
      if (findingsSort.col === 'cvss') {
        va = a?.cvss_score ?? -1; vb = b?.cvss_score ?? -1;
      } else if (findingsSort.col === 'confidence') {
        va = a?.confidence ?? -1; vb = b?.confidence ?? -1;
      } else {
        va = a?.risk_score ?? -1; vb = b?.risk_score ?? -1;
      }
      return findingsSort.dir === 'asc' ? va - vb : vb - va;
    });

    return list;
  }, [safeFindings, activePriorities, kevOnly, assetFilter, textSearch, findingsSort]);

  const sortedServices = useMemo(() => {
    const order = { unmatched: 0, lookup_failed: 1, checked: 2 };
    return [...safeServices]
      .filter(s => !coverageOnlyUnassessed || s?.status !== 'checked')
      .sort((a, b) => {
        const od = (order[a?.status] ?? 3) - (order[b?.status] ?? 3);
        if (od !== 0) return od;
        const aa = a?.asset ?? '';
        const ba = b?.asset ?? '';
        if (aa < ba) return -1;
        if (aa > ba) return 1;
        return (a?.port ?? 0) - (b?.port ?? 0);
      });
  }, [safeServices, coverageOnlyUnassessed]);

  // unique assets for findings select
  const uniqueAssets = useMemo(
    () => [...new Set(safeFindings.map(f => f?.asset).filter(Boolean))].sort(),
    [safeFindings]
  );

  // ── Error state ──────────────────────────────────────────
  if (error) {
    return (
      <div className="app-shell">
        <div className="main-content">
          <div className="error-message premium-card">{error}</div>
        </div>
      </div>
    );
  }

  // ── First-load skeleton ──────────────────────────────────
  if (summary === null) {
    return (
      <div className="app-shell">
        <aside className="sidebar">
          <div className="sidebar-header">
            <div className="avatar-placeholder">EP</div>
            <div className="sidebar-logo">
              <svg className="logo-icon" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2.5">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </div>
          </div>
        </aside>
        <main className="main-content">
          <div className="skeleton-container premium-card">
            <div className="skeleton-bar skeleton-title"></div>
            <div className="skeleton-cards-grid">
              <div className="skeleton-bar skeleton-card"></div>
              <div className="skeleton-bar skeleton-card"></div>
              <div className="skeleton-bar skeleton-card"></div>
              <div className="skeleton-bar skeleton-card"></div>
            </div>
            <div className="skeleton-bar skeleton-table"></div>
          </div>
        </main>
      </div>
    );
  }

  // ── Derived display values ───────────────────────────────
  const pieData = [
    { name: 'Critical', value: summary?.critical_count ?? 0, color: '#ef4444' },
    { name: 'High',     value: summary?.high_count     ?? 0, color: '#f97316' },
    { name: 'Medium',   value: summary?.medium_count   ?? 0, color: '#eab308' },
    { name: 'Low',      value: summary?.low_count      ?? 0, color: '#22c55e' },
  ];

  const notAssessedCount = (summary?.services_unmatched ?? 0) + (summary?.services_lookup_failed ?? 0);

  const currentDatasetMeta = safeDatasets.find(d => d.name === dataset);
  const datasetDescription = currentDatasetMeta?.description ?? '';
  const isSample = dataset === 'sample';

  const displayedFindings = filteredFindings.slice(0, findingsShown);

  function toggleSort(col) {
    setFindingsSort(prev =>
      prev.col === col
        ? { col, dir: prev.dir === 'desc' ? 'asc' : 'desc' }
        : { col, dir: 'desc' }
    );
  }

  function togglePriority(p) {
    setActivePriorities(prev => ({ ...prev, [p]: !prev[p] }));
  }

  const isGraphDataReady = safeAssets.length > 0;

  // ── Render ───────────────────────────────────────────────
  return (
    <div className={`app-shell${switching ? ' switching' : ''}`}>

      {/* ── Sidebar ── */}
      <aside className="sidebar">
        <div className="sidebar-top">
          <div className="sidebar-header">
            <div className="avatar-placeholder" title="Enterprise User Profile">EP</div>
            <div className="sidebar-logo">
              <svg className="logo-icon" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </div>
          </div>

          <nav className="sidebar-nav">
            <a href="#overview" className="nav-item active">
              <span className="nav-icon-wrapper">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <rect x="3" y="3" width="7" height="7" rx="1"/>
                  <rect x="14" y="3" width="7" height="7" rx="1"/>
                  <rect x="14" y="14" width="7" height="7" rx="1"/>
                  <rect x="3" y="14" width="7" height="7" rx="1"/>
                </svg>
              </span>
              <span>Overview</span>
            </a>
            <a href="#assets" className="nav-item">
              <span className="nav-icon-wrapper">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/>
                  <rect x="2" y="14" width="20" height="8" rx="2" ry="2"/>
                  <line x1="6" y1="6" x2="6.01" y2="6"/>
                  <line x1="6" y1="18" x2="6.01" y2="18"/>
                </svg>
              </span>
              <span>Assets</span>
            </a>
            <a href="#coverage" className="nav-item">
              <span className="nav-icon-wrapper">
                {/* clipboard-check icon */}
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2"/>
                  <rect x="9" y="3" width="6" height="4" rx="1"/>
                  <polyline points="9 12 11 14 15 10"/>
                </svg>
              </span>
              <span>Coverage</span>
            </a>
            <a href="#topology" className="nav-item">
              <span className="nav-icon-wrapper">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="18" cy="5" r="3"/>
                  <circle cx="6" cy="12" r="3"/>
                  <circle cx="18" cy="19" r="3"/>
                  <line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/>
                  <line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>
                </svg>
              </span>
              <span>Topology</span>
            </a>
            <a href="#findings" className="nav-item">
              <span className="nav-icon-wrapper">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                  <line x1="12" y1="9" x2="12" y2="13"/>
                  <line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
              </span>
              <span>Findings</span>
            </a>
          </nav>
        </div>
      </aside>

      {/* ── Main content ── */}
      <main className="main-content">

        {/* ── Top bar ── */}
        <div className="top-bar-row">
          <div className="top-bar-left">
            <h1 className="dashboard-title">Dashboard</h1>

            {/* Dataset pill segmented control */}
            <div className="dataset-toggle" role="group" aria-label="Select dataset">
              {datasets.length > 0 ? datasets.map(ds => (
                <button
                  key={ds.name}
                  className={`dataset-toggle-btn${dataset === ds.name ? ' dataset-toggle-active' : ''}`}
                  aria-pressed={dataset === ds.name}
                  disabled={!ds.available}
                  title={!ds.available ? 'Not available on this machine' : ds.label}
                  onClick={() => ds.available && setDataset(ds.name)}
                >
                  {ds.label}
                </button>
              )) : (
                <>
                  <button className={`dataset-toggle-btn${dataset === 'sample' ? ' dataset-toggle-active' : ''}`} onClick={() => setDataset('sample')}>Sample data</button>
                  <button className={`dataset-toggle-btn${dataset === 'live' ? ' dataset-toggle-active' : ''}`} onClick={() => setDataset('live')}>Live scan</button>
                </>
              )}
            </div>

            <span className="dataset-caption">{datasetDescription}</span>

            {isSample ? (
              <span className="badge badge-simulated">SIMULATED DATA</span>
            ) : (
              <span className="badge badge-real-scan">REAL SCAN</span>
            )}
          </div>

          <div className="top-bar-right">
            <button className="btn-download-pill" onClick={handleDownloadReport}>
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
                <polyline points="7 10 12 15 17 10"/>
                <line x1="12" y1="15" x2="12" y2="3"/>
              </svg>
              <span>Download Report</span>
            </button>
          </div>
        </div>

        {/* ── Overview: priority cards ── */}
        <section id="overview" className="summary-cards-section">
          <div className="card card-critical premium-card">
            <div className="card-top-row">
              <div className="icon-badge icon-badge-critical">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ef4444" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/>
                  <line x1="12" y1="8" x2="12" y2="12"/>
                  <line x1="12" y1="16" x2="12.01" y2="16"/>
                </svg>
              </div>
              <span className="card-title">Critical</span>
            </div>
            <span className="card-value" style={{ color: '#ef4444' }}>{summary?.critical_count ?? 0}</span>
          </div>

          <div className="card card-high premium-card">
            <div className="card-top-row">
              <div className="icon-badge icon-badge-high">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#f97316" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                  <line x1="12" y1="9" x2="12" y2="13"/>
                  <line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
              </div>
              <span className="card-title">High</span>
            </div>
            <span className="card-value" style={{ color: '#f97316' }}>{summary?.high_count ?? 0}</span>
          </div>

          <div className="card card-medium premium-card">
            <div className="card-top-row">
              <div className="icon-badge icon-badge-medium">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#eab308" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="12" cy="12" r="10"/>
                  <line x1="12" y1="16" x2="12" y2="12"/>
                  <line x1="12" y1="8" x2="12.01" y2="8"/>
                </svg>
              </div>
              <span className="card-title">Medium</span>
            </div>
            <span className="card-value" style={{ color: '#eab308' }}>{summary?.medium_count ?? 0}</span>
          </div>

          <div className="card card-low premium-card">
            <div className="card-top-row">
              <div className="icon-badge icon-badge-low">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#22c55e" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
                  <polyline points="22 4 12 14.01 9 11.01"/>
                </svg>
              </div>
              <span className="card-title">Low</span>
            </div>
            <span className="card-value" style={{ color: '#22c55e' }}>{summary?.low_count ?? 0}</span>
          </div>
        </section>

        {/* ── Overview: donut chart ── */}
        <section className="dashboard-section">
          <div className="donut-chart-card premium-card">
            <div className="donut-card-header">
              <h2>Findings by Severity</h2>
              <span className="section-description">Distribution of vulnerabilities across risk levels</span>
            </div>
            <div className="donut-content-layout">
              <div className="donut-chart-wrapper">
                <ResponsiveContainer width="100%" height={220}>
                  <PieChart>
                    <Pie data={pieData} cx="50%" cy="50%" innerRadius={65} outerRadius={90} paddingAngle={4} dataKey="value">
                      {pieData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.color} stroke="#1e293b" strokeWidth={2} />
                      ))}
                    </Pie>
                  </PieChart>
                </ResponsiveContainer>
                <div className="donut-center-label">
                  <span className="donut-total-count">{summary?.total_findings ?? 0}</span>
                  <span className="donut-total-text">Total</span>
                </div>
              </div>
              <div className="donut-legend-grid">
                {pieData.map(item => (
                  <div key={item.name} className="donut-legend-item">
                    <span className="donut-legend-dot" style={{ backgroundColor: item.color }}></span>
                    <span className="donut-legend-name">{item.name}</span>
                    <span className="donut-legend-count" style={{ color: item.color }}>{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* ── Overview: KPI row ── */}
        <section className="kpi-row">
          <div className="kpi-card premium-card">
            <span className="kpi-label">Assets</span>
            <span className="kpi-value">{summary?.total_assets ?? 0}</span>
          </div>
          <div className="kpi-card premium-card">
            <span className="kpi-label">Services</span>
            <span className="kpi-value">{summary?.total_services ?? 0}</span>
          </div>
          <div className="kpi-card premium-card">
            <span className="kpi-label">Known exploited</span>
            <span className="kpi-value" style={{ color: notAssessedCount > 0 ? 'var(--color-critical)' : undefined }}>
              {summary?.known_exploited_count ?? 0}
            </span>
            <span className="kpi-sublabel">in the CISA KEV catalog</span>
          </div>
          <div className="kpi-card premium-card">
            <span className="kpi-label">Not assessed</span>
            <span className="kpi-value" style={{ color: notAssessedCount > 0 ? 'var(--color-medium)' : undefined }}>
              {notAssessedCount}
            </span>
            <span className="kpi-sublabel">{notAssessedCount === 1 ? 'service' : 'services'} we could not check</span>
          </div>
        </section>

        {/* ── Assets section ── */}
        <section id="assets" className="dashboard-section">
          <div className="section-header-block">
            <div className="section-title-row">
              <svg className="section-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2">
                <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/>
                <rect x="2" y="14" width="20" height="8" rx="2" ry="2"/>
                <line x1="6" y1="6" x2="6.01" y2="6"/>
                <line x1="6" y1="18" x2="6.01" y2="18"/>
              </svg>
              <div>
                <span className="section-label">OVERVIEW</span>
                <h2>Asset Inventory</h2>
              </div>
            </div>
            <p className="section-description">All discovered assets within the authorized scan scope</p>
          </div>

          <div className="table-responsive premium-card">
            <table className="dashboard-table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>IP</th>
                  <th>Vendor</th>
                  <th>Exposure</th>
                  <th>Role</th>
                  <th>Criticality</th>
                  <th>Services</th>
                  <th>Findings</th>
                  <th>Max risk</th>
                </tr>
              </thead>
              <tbody>
                {assets.length > 0 ? assets.map(asset => {
                  const hasFindings = asset.finding_count > 0;
                  return (
                    <tr key={asset.id ?? asset.hostname}>
                      <td className="font-mono">{asset.hostname}</td>
                      <td className="font-mono">{asset.ip ?? '—'}</td>
                      <td>{asset.vendor ?? <span style={{ color: 'var(--color-dim)' }}>—</span>}</td>
                      <td>
                        <span className={`badge badge-exposure badge-${String(asset.exposure ?? '').toLowerCase()}`}>
                          {asset.exposure}
                        </span>
                      </td>
                      <td>
                        {String(asset.role ?? '').toLowerCase() === 'gateway' ? (
                          <span className="badge badge-role-gateway">Gateway</span>
                        ) : null}
                      </td>
                      <td className="font-mono">{asset.criticality}</td>
                      <td className="font-mono">{asset.service_count ?? '—'}</td>
                      <td className="font-mono">{asset.finding_count}</td>
                      <td>
                        {hasFindings
                          ? <span className="font-mono" style={{ color: riskColor(asset.max_risk) }}>{asset.max_risk}</span>
                          : <span style={{ color: 'var(--color-dim)' }}>—</span>}
                      </td>
                    </tr>
                  );
                }) : (
                  <tr><td colSpan="9" className="no-data">No assets found</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* ── Coverage section ── */}
        <section id="coverage" className="dashboard-section">
          <div className="section-header-block">
            <div className="section-title-row">
              <svg className="section-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2">
                <path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2"/>
                <rect x="9" y="3" width="6" height="4" rx="1"/>
                <polyline points="9 12 11 14 15 10"/>
              </svg>
              <div>
                <span className="section-label">ASSESSMENT</span>
                <h2>Service coverage</h2>
              </div>
            </div>
            <p className="section-description">
              Services marked <strong>Not assessed</strong> had no exact version or CPE to look up. They are not necessarily safe.
            </p>
          </div>

          <div className="coverage-controls">
            <label className="coverage-checkbox-label">
              <input
                type="checkbox"
                checked={coverageOnlyUnassessed}
                onChange={e => setCoverageOnlyUnassessed(e.target.checked)}
              />
              Show only not assessed
            </label>
          </div>

          <div className="table-responsive premium-card">
            <table className="dashboard-table">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Port</th>
                  <th>Service</th>
                  <th>Findings</th>
                  <th>Max risk</th>
                  <th>Status</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {sortedServices.length > 0 ? sortedServices.map(svc => {
                  const serviceLabel = [svc.product, svc.version].filter(Boolean).join(' ') || svc.service_name || '—';
                  const statusPillClass =
                    svc.status === 'checked' ? 'badge-status-checked' :
                    svc.status === 'lookup_failed' ? 'badge-status-failed' :
                    'badge-status-unmatched';
                  const findingCount = svc.finding_count ?? 0;
                  const findingWord = findingCount === 1 ? 'finding' : 'findings';
                  const statusLabel =
                    svc.status === 'checked' ? 'Assessed' :
                    svc.status === 'lookup_failed'
                      ? (findingCount > 0 ? `${findingCount} ${findingWord} - lookup failed` : 'Lookup failed') :
                    (findingCount > 0 ? `${findingCount} ${findingWord} - CVE lookup not possible` : 'Not assessed');
                  const statusTooltip =
                    'Assessed = a CVE lookup was possible. Not assessed = no exact version or CPE to look up; rule-based checks still ran.';
                  return (
                    <tr key={svc.id}>
                      <td className="font-mono">{svc.asset}</td>
                      <td className="font-mono">{svc.port}</td>
                      <td>{serviceLabel}</td>
                      <td className="font-mono">{svc.finding_count}</td>
                      <td>
                        {svc.max_risk_score > 0
                          ? <span className="font-mono" style={{ color: riskColor(svc.max_risk_score) }}>{svc.max_risk_score}</span>
                          : <span style={{ color: 'var(--color-dim)' }}>—</span>}
                      </td>
                      <td><span className={`badge ${statusPillClass}`} title={statusTooltip}>{statusLabel}</span></td>
                      <td className="note-cell" title={svc.note ?? ''}>{svc.note ?? ''}</td>
                    </tr>
                  );
                }) : (
                  <tr><td colSpan="7" className="no-data">No services found</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* ── Topology section ── */}
        <section id="topology" className="dashboard-section">
          <div className="section-header-block">
            <div className="section-title-row">
              <svg className="section-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2">
                <circle cx="18" cy="5" r="3"/>
                <circle cx="6" cy="12" r="3"/>
                <circle cx="18" cy="19" r="3"/>
                <line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/>
                <line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>
              </svg>
              <div>
                <span className="section-label">TOPOLOGY</span>
                <h2>Attack Surface Graph</h2>
              </div>
            </div>
            <p className="section-description">Interactive visual map of attack paths and entry-point exposure topology</p>
          </div>
          {isGraphDataReady ? (
            <AttackSurfaceGraph assets={assets} services={services} findings={findings} />
          ) : (
            <div className="no-data premium-card">Graph data loading...</div>
          )}
        </section>

        {/* ── Findings section ── */}
        <section id="findings" className="dashboard-section">
          <div className="section-header-block">
            <div className="section-title-row">
              <svg className="section-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" strokeWidth="2">
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                <line x1="12" y1="9" x2="12" y2="13"/>
                <line x1="12" y1="17" x2="12.01" y2="17"/>
              </svg>
              <div>
                <span className="section-label">VULNERABILITIES</span>
                <h2>Findings</h2>
              </div>
            </div>
            <p className="section-description">Identified vulnerabilities, misconfigurations, and risk prioritization scores</p>
          </div>

          {/* Filter controls */}
          <div className="findings-controls">
            {/* Priority chips */}
            <div className="priority-chips">
              {['critical','high','medium','low'].map(p => (
                <button
                  key={p}
                  className={`priority-chip priority-chip-${p}${activePriorities[p] ? ' priority-chip-active' : ''}`}
                  onClick={() => togglePriority(p)}
                  title={`Toggle ${p}`}
                >
                  {p.charAt(0).toUpperCase() + p.slice(1)} <span className="chip-count">{priorityCounts[p]}</span>
                </button>
              ))}
            </div>

            {/* KEV toggle */}
            <label className="kev-toggle-label">
              <input type="checkbox" checked={kevOnly} onChange={e => setKevOnly(e.target.checked)} />
              Known exploited only
            </label>

            {/* Asset select (only when >1 unique asset) */}
            {uniqueAssets.length > 1 && (
              <select
                className="findings-asset-select"
                value={assetFilter}
                onChange={e => setAssetFilter(e.target.value)}
              >
                <option value="">All assets</option>
                {uniqueAssets.map(a => <option key={a} value={a}>{a}</option>)}
              </select>
            )}

            {/* Text search */}
            <input
              className="findings-search"
              type="text"
              placeholder="Search CVE or product…"
              value={textSearch}
              onChange={e => setTextSearch(e.target.value)}
            />
          </div>

          <span className="findings-count-line">
            Showing {displayedFindings.length} of {filteredFindings.length} {filteredFindings.length === 1 ? 'finding' : 'findings'}
          </span>

          <div className="table-responsive-noscroll premium-card">
            <table className="dashboard-table">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Port</th>
                  <th>Product/Version</th>
                  <th>CVE</th>
                  <th className="sortable-th" onClick={() => toggleSort('cvss')}>
                    CVSS <SortIcon dir={findingsSort.col === 'cvss' ? findingsSort.dir : null} />
                  </th>
                  <th className="sortable-th" onClick={() => toggleSort('risk')}>
                    Risk <SortIcon dir={findingsSort.col === 'risk' ? findingsSort.dir : null} />
                  </th>
                  <th>Priority</th>
                  <th className="sortable-th" onClick={() => toggleSort('confidence')}>
                    Confidence <SortIcon dir={findingsSort.col === 'confidence' ? findingsSort.dir : null} />
                  </th>
                </tr>
              </thead>
              <tbody>
                {displayedFindings.length > 0 ? displayedFindings.map(f => {
                  const isCritical = String(f.priority ?? '').toLowerCase() === 'critical';
                  const confPct = f.confidence != null ? Math.round(f.confidence * 100) : null;
                  const confidenceTip = "Lower confidence: the match uses the upstream version only, and distributions such as Ubuntu backport security fixes, so this CVE may already be patched.";
                  return (
                    <tr key={f.id} className={isCritical ? 'row-critical' : ''}>
                      <td className="font-mono">{f.asset}</td>
                      <td className="font-mono">{f.port}</td>
                      <td>{`${f.product ?? ''} ${f.version ?? ''}`.trim() || '—'}</td>
                      <td>
                        <span className="cve-cell">
                          {f.cve_id ? (
                            /^CVE-\d{4}-\d{4,}$/.test(f.cve_id) ? (
                              <a href={`https://nvd.nist.gov/vuln/detail/${f.cve_id}`} target="_blank" rel="noopener noreferrer" className="cve-link">
                                {f.cve_id}
                              </a>
                            ) : (
                              <>
                                <span className="font-mono">{f.cve_id}</span>
                                <span
                                  className="badge"
                                  title="Rule-based check, not a CVE"
                                  style={{
                                    background: 'rgba(148, 163, 184, 0.15)',
                                    color: '#94a3b8',
                                    border: '1px solid rgba(148, 163, 184, 0.35)',
                                    fontSize: '0.65rem',
                                    padding: '2px 6px',
                                  }}
                                >
                                  RULE
                                </span>
                              </>
                            )
                          ) : '—'}
                          {f.known_exploited && <span className="badge badge-kev">KEV</span>}
                        </span>
                      </td>
                      <td className="font-mono">{f.cvss_score != null ? Number(f.cvss_score).toFixed(1) : '—'}</td>
                      <td>
                        <span className="font-mono" style={{ color: riskColor(f.risk_score) }}>
                          {f.risk_score ?? '—'}
                        </span>
                      </td>
                      <td>
                        <span className={`badge badge-priority badge-${String(f.priority ?? '').toLowerCase()}`}>
                          {f.priority}
                        </span>
                      </td>
                      <td>
                        {confPct != null ? (
                          <span
                            className="font-mono"
                            title={confPct < 100 ? confidenceTip : undefined}
                            style={{ cursor: confPct < 100 ? 'help' : undefined }}
                          >
                            {confPct}%
                          </span>
                        ) : '—'}
                      </td>
                    </tr>
                  );
                }) : (
                  <tr><td colSpan="8" className="no-data">No findings match the current filters</td></tr>
                )}
              </tbody>
            </table>
          </div>

          {filteredFindings.length > findingsShown && (
            <button className="show-more-btn" onClick={() => setFindingsShown(n => n + 25)}>
              Show 25 more
            </button>
          )}
        </section>

        {/* ── Footer ── */}
        <footer className="dashboard-footer">
          <p>Generated by EASEMP — Enterprise Attack Surface &amp; Exposure Management Platform</p>
        </footer>
      </main>
    </div>
  );
}

export default App;
