import React, { useState, useEffect, useMemo } from 'react';

/**
 * AttackSurfaceGraph Component
 *
 * Interactive multi-device network topology SVG + selected-host service strip.
 * - Top Node: Internet (WAN)
 * - Row 1: Gateway (if any) or External assets
 * - Wrapped rows (max 6 per row): Remaining internal/host assets
 */

function getRiskColor(score) {
  if (score >= 76) return '#ef4444'; // Red / Critical (>=76)
  if (score >= 51) return '#f97316'; // Orange / High (51-75)
  if (score >= 26) return '#eab308'; // Yellow / Medium (26-50)
  return '#22c55e';                  // Green / Low (<=25)
}

function truncateHostname(name) {
  const s = String(name || '');
  return s.length > 16 ? `${s.slice(0, 15)}…` : s;
}

function getHostAppearance(node) {
  if (node.serviceCount === 0) {
    return { stroke: '#64748b', dashed: false, text: '-', textColor: '#94a3b8' };
  }
  if (node.findingCount === 0 && node.notAssessedCount > 0) {
    return { stroke: '#eab308', dashed: true, text: '?', textColor: '#eab308' };
  }
  if (node.findingCount === 0) {
    return { stroke: '#22c55e', dashed: false, text: '0', textColor: '#f8fafc' };
  }
  if (node.maxRisk > 0) {
    return { stroke: getRiskColor(node.maxRisk), dashed: false, text: String(node.maxRisk), textColor: '#f8fafc' };
  }
  return { stroke: '#22c55e', dashed: false, text: '0', textColor: '#f8fafc' };
}

function getServiceBoxBorder(svc) {
  if (svc.status === 'lookup_failed') return '1.5px dashed #ef4444';
  if (svc.status !== 'checked') return '1.5px dashed #eab308';
  if (svc.findingCount > 0) return `1.5px solid ${getRiskColor(svc.maxRisk)}`;
  return '1.5px solid #22c55e';
}

function chunkRows(items, size) {
  const rows = [];
  for (let i = 0; i < items.length; i += size) {
    rows.push(items.slice(i, i + size));
  }
  return rows;
}

function AttackSurfaceGraph({ assets = [], services = [], findings = [] }) {
  // 1. Per-asset derived stats
  const assetStats = useMemo(() => {
    const safeAssets = Array.isArray(assets) ? assets : [];
    const safeServices = Array.isArray(services) ? services : [];
    const safeFindings = Array.isArray(findings) ? findings : [];

    return safeAssets.map((asset) => {
      const hostname = asset.hostname;
      const assetFindings = safeFindings.filter((f) => f.asset === hostname);
      const assetServices = safeServices.filter((s) => s.asset === hostname);

      const maxRisk =
        assetFindings.length > 0
          ? Math.max(...assetFindings.map((f) => Number(f.risk_score) || 0))
          : 0;
      const findingCount = assetFindings.length;
      const serviceCount = assetServices.length;
      const notAssessedCount = assetServices.filter((s) => s.status !== 'checked').length;

      return {
        ...asset,
        maxRisk,
        findingCount,
        serviceCount,
        notAssessedCount,
      };
    });
  }, [assets, services, findings]);

  // Default selection: asset with highest maxRisk (ties: first)
  const defaultSelectedHostname = useMemo(() => {
    if (assetStats.length === 0) return '';
    let best = assetStats[0];
    for (let i = 1; i < assetStats.length; i += 1) {
      if (assetStats[i].maxRisk > best.maxRisk) {
        best = assetStats[i];
      }
    }
    return best.hostname;
  }, [assetStats]);

  const [selectedHostname, setSelectedHostname] = useState(defaultSelectedHostname);

  // Reset selection when assets prop changes
  useEffect(() => {
    setSelectedHostname(defaultSelectedHostname);
  }, [assets, defaultSelectedHostname]);

  // 2. Per-service derived stats for the selected asset
  const selectedServices = useMemo(() => {
    if (!selectedHostname) return [];
    const safeServices = Array.isArray(services) ? services : [];
    const safeFindings = Array.isArray(findings) ? findings : [];

    const hostServices = safeServices.filter((s) => s.asset === selectedHostname);
    const hostFindings = safeFindings.filter((f) => f.asset === selectedHostname);

    return hostServices.map((svc) => {
      const svcFindings = hostFindings.filter((f) => f.port === svc.port);
      const maxRisk =
        svcFindings.length > 0
          ? Math.max(...svcFindings.map((f) => Number(f.risk_score) || 0))
          : 0;
      return {
        ...svc,
        maxRisk,
        findingCount: svcFindings.length,
        status: svc.status,
      };
    });
  }, [selectedHostname, services, findings]);

  // Return null when there are no assets
  if (!assets || assets.length === 0) {
    return null;
  }

  // Cap displayed hosts at 60 (keep gateway/external anchors first if > 60)
  const MAX_HOSTS = 60;
  const totalHosts = assetStats.length;
  const hiddenHostCount = Math.max(0, totalHosts - MAX_HOSTS);
  const visibleHosts = assetStats.slice(0, MAX_HOSTS);

  const nodeRadius = totalHosts <= 8 ? 28 : totalHosts <= 16 ? 22 : 18;
  const width = 800;
  const internetNode = {
    id: 'internet-node',
    label: 'Internet',
    x: width / 2,
    y: 58,
    color: '#38bdf8',
  };

  // Topology grouping
  const gatewayHosts = visibleHosts.filter(
    (a) => String(a.role || '').toLowerCase() === 'gateway'
  );
  const hasGateway = gatewayHosts.length > 0;

  let topRowHosts = [];
  let remainingHosts = [];

  if (hasGateway) {
    topRowHosts = gatewayHosts;
    remainingHosts = visibleHosts.filter(
      (a) => String(a.role || '').toLowerCase() !== 'gateway'
    );
  } else {
    const externalHosts = visibleHosts.filter(
      (a) => String(a.exposure || '').toLowerCase() === 'external'
    );
    if (externalHosts.length > 0) {
      topRowHosts = externalHosts;
      remainingHosts = visibleHosts.filter(
        (a) => String(a.exposure || '').toLowerCase() !== 'external'
      );
    } else {
      topRowHosts = [];
      remainingHosts = visibleHosts;
    }
  }

  const topRows = chunkRows(topRowHosts, 6);
  const lowerRows = chunkRows(remainingHosts, 6);
  const allHostRows = [...topRows, ...lowerRows];

  const rowSpacing = nodeRadius >= 28 ? 132 : nodeRadius >= 22 ? 116 : 104;
  const firstRowY = 185;
  const height = Math.max(300, firstRowY + Math.max(0, allHostRows.length - 1) * rowSpacing + nodeRadius + 65);

  const positionedNodes = [];
  allHostRows.forEach((row, rowIdx) => {
    const y = firstRowY + rowIdx * rowSpacing;
    row.forEach((host, colIdx) => {
      const x = ((colIdx + 1) * width) / (row.length + 1);
      positionedNodes.push({
        ...host,
        x,
        y,
        isGateway: String(host.role || '').toLowerCase() === 'gateway',
        isExternal: String(host.exposure || '').toLowerCase() === 'external',
      });
    });
  });

  // Determine link target for each positioned host
  let primaryPivot = null;
  if (hasGateway) {
    primaryPivot = positionedNodes.find((n) => n.isGateway) || null;
  } else {
    const extNodes = positionedNodes.filter((n) => n.isExternal);
    if (extNodes.length > 0) {
      primaryPivot = extNodes.reduce((highest, current) => {
        const curCrit = Number(current.criticality) || 0;
        const highCrit = Number(highest.criticality) || 0;
        return curCrit > highCrit ? current : highest;
      }, extNodes[0]);
    }
  }

  const edges = positionedNodes.map((node) => {
    if (hasGateway) {
      if (node.isGateway) {
        return { key: `edge-${node.id || node.hostname}`, from: internetNode, to: node, dashed: true };
      }
      const target = primaryPivot || internetNode;
      return { key: `edge-${node.id || node.hostname}`, from: target, to: node, dashed: false };
    }
    if (node.isExternal) {
      return { key: `edge-${node.id || node.hostname}`, from: internetNode, to: node, dashed: true };
    }
    const target = primaryPivot || internetNode;
    return {
      key: `edge-${node.id || node.hostname}`,
      from: target,
      to: node,
      dashed: target === internetNode,
    };
  });

  const handleSelectHost = (hostname) => {
    setSelectedHostname(hostname);
  };

  const handleKeyDown = (e, hostname) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      setSelectedHostname(hostname);
    }
  };

  return (
    <div className="attack-surface-graph-container premium-card">
      {/* Terminal Header Bar */}
      <div className="terminal-header-bar">
        <span className="terminal-title">ATTACK-SURFACE.TOPOLOGY</span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="attack-surface-svg"
        style={{ width: '100%', height: 'auto', display: 'block' }}
      >
        {/* LAYER 1: CONNECTING LINES */}
        <g className="graph-edges">
          {edges.map((edge) => (
            <line
              key={edge.key}
              x1={edge.from.x}
              y1={edge.from.y}
              x2={edge.to.x}
              y2={edge.to.y}
              stroke={edge.dashed ? '#475569' : '#334155'}
              strokeWidth="2"
              strokeDasharray={edge.dashed ? '4 4' : undefined}
            />
          ))}
        </g>

        {/* LAYER 2: INTERNET NODE */}
        <g className="internet-node">
          <circle
            cx={internetNode.x}
            cy={internetNode.y}
            r={nodeRadius}
            fill="#0f172a"
            stroke={internetNode.color}
            strokeWidth="3"
          />
          <text
            x={internetNode.x}
            y={internetNode.y + 4}
            fill="#38bdf8"
            fontSize={nodeRadius >= 28 ? 12 : 10}
            fontWeight="600"
            textAnchor="middle"
          >
            WAN
          </text>
          <text
            x={internetNode.x}
            y={internetNode.y + nodeRadius + 16}
            fill="#94a3b8"
            fontSize="12"
            fontWeight="500"
            textAnchor="middle"
          >
            Internet
          </text>
        </g>

        {/* LAYER 3: HOST NODES */}
        {positionedNodes.map((node) => {
          const appearance = getHostAppearance(node);
          const isSelected = node.hostname === selectedHostname;
          const exposureLabel = String(node.exposure || 'internal');
          const exposureTag = `[${exposureLabel.charAt(0).toUpperCase() + exposureLabel.slice(1).toLowerCase()}]`;
          const tooltip = `${node.hostname} - ${node.findingCount} ${node.findingCount === 1 ? 'finding' : 'findings'}, max risk ${node.maxRisk}, ${node.serviceCount} ${node.serviceCount === 1 ? 'service' : 'services'} (${node.notAssessedCount} not assessed)`;

          return (
            <g
              key={`host-${node.id || node.hostname}`}
              tabIndex={0}
              role="button"
              aria-label={`Select host ${node.hostname}`}
              aria-pressed={isSelected}
              onClick={() => handleSelectHost(node.hostname)}
              onKeyDown={(e) => handleKeyDown(e, node.hostname)}
              style={{ cursor: 'pointer', outline: 'none' }}
            >
              <title>{tooltip}</title>

              {isSelected && (
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={nodeRadius + 5}
                  fill="none"
                  stroke="#38bdf8"
                  strokeWidth="2"
                />
              )}

              <circle
                cx={node.x}
                cy={node.y}
                r={nodeRadius}
                fill="#0f172a"
                stroke={appearance.stroke}
                strokeWidth="3"
                strokeDasharray={appearance.dashed ? '4 3' : undefined}
              />

              <text
                x={node.x}
                y={node.y + 4}
                fill={appearance.textColor}
                fontSize={nodeRadius >= 28 ? 13 : 11}
                fontFamily="JetBrains Mono, monospace"
                fontWeight="600"
                textAnchor="middle"
              >
                {appearance.text}
              </text>

              {node.isGateway && (
                <g>
                  <rect
                    x={node.x + nodeRadius - 12}
                    y={node.y - nodeRadius - 6}
                    width="24"
                    height="14"
                    rx="4"
                    fill="#1e293b"
                    stroke="#38bdf8"
                    strokeWidth="1"
                  />
                  <text
                    x={node.x + nodeRadius}
                    y={node.y - nodeRadius + 4}
                    fill="#38bdf8"
                    fontSize="8.5"
                    fontFamily="JetBrains Mono, monospace"
                    fontWeight="700"
                    textAnchor="middle"
                  >
                    GW
                  </text>
                </g>
              )}

              <text
                x={node.x}
                y={node.y + nodeRadius + 15}
                fill="#cbd5e1"
                fontSize="11"
                fontFamily="JetBrains Mono, monospace"
                fontWeight="500"
                textAnchor="middle"
              >
                {truncateHostname(node.hostname)}
              </text>

              <text
                x={node.x}
                y={node.y + nodeRadius + 28}
                fill="#64748b"
                fontSize="10"
                textAnchor="middle"
              >
                {exposureTag}
              </text>
            </g>
          );
        })}
      </svg>

      {/* Topology disclaimer + truncation notice */}
      <div
        style={{
          padding: '8px 16px',
          fontSize: '0.78rem',
          color: '#64748b',
          borderBottom: '1px solid var(--color-border)',
          display: 'flex',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '8px',
        }}
      >
        <span>Links to internal hosts are modelled, not discovered topology.</span>
        {hiddenHostCount > 0 && (
          <span style={{ color: '#94a3b8' }}>
            +{hiddenHostCount} more hosts (see the Assets table)
          </span>
        )}
      </div>

      {/* Graph Legend */}
      <div className="graph-legend">
        <div className="legend-item">
          <span className="legend-dot dot-critical"></span>
          Critical (&ge;76)
        </div>
        <div className="legend-item">
          <span className="legend-dot dot-high"></span>
          High (51–75)
        </div>
        <div className="legend-item">
          <span className="legend-dot dot-medium"></span>
          Medium (26–50)
        </div>
        <div className="legend-item">
          <span className="legend-dot dot-low"></span>
          Low (&le;25)
        </div>
        <div className="legend-item">
          <span
            style={{
              width: 10,
              height: 10,
              borderRadius: '50%',
              border: '1.5px dashed #eab308',
              display: 'inline-block',
            }}
          ></span>
          Not assessed (dashed)
        </div>
        <div className="legend-item">
          <span
            style={{
              width: 10,
              height: 10,
              borderRadius: '50%',
              border: '1.5px solid #64748b',
              display: 'inline-block',
            }}
          ></span>
          No open ports (grey)
        </div>
      </div>

      {/* Selected Host Services Strip */}
      {selectedHostname && (
        <div
          style={{
            padding: '16px 20px',
            borderTop: '1px solid var(--color-border)',
            backgroundColor: 'rgba(15, 23, 42, 0.45)',
          }}
        >
          <div
            style={{
              fontSize: '0.85rem',
              fontWeight: 600,
              color: '#e2e8f0',
              marginBottom: '12px',
              fontFamily: 'JetBrains Mono, monospace',
            }}
          >
            Services on {selectedHostname}
          </div>

          {selectedServices.length > 0 ? (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, minmax(0, 1fr))',
                gap: '10px',
              }}
            >
              {selectedServices.map((svc, idx) => {
                const title = `${svc.port} ${svc.product || svc.service_name || 'unknown'}`;
                const findingWord = svc.findingCount === 1 ? 'finding' : 'findings';
                let subtitle;
                if (svc.status === 'lookup_failed') {
                  subtitle =
                    svc.findingCount > 0
                      ? `${svc.findingCount} ${findingWord} - lookup failed`
                      : 'lookup failed';
                } else if (svc.status !== 'checked') {
                  subtitle =
                    svc.findingCount > 0
                      ? `${svc.findingCount} ${findingWord} - CVE lookup not possible`
                      : 'not assessed';
                } else {
                  subtitle = `${svc.findingCount} ${findingWord} - max ${svc.maxRisk}`;
                }

                return (
                  <div
                    key={svc.id ?? `${svc.port}-${idx}`}
                    style={{
                      border: getServiceBoxBorder(svc),
                      borderRadius: '10px',
                      padding: '10px 12px',
                      backgroundColor: '#0f172a',
                      minWidth: 0,
                    }}
                  >
                    <div
                      style={{
                        fontSize: '0.8rem',
                        fontWeight: 600,
                        color: '#f8fafc',
                        fontFamily: 'JetBrains Mono, monospace',
                        whiteSpace: 'nowrap',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                      }}
                      title={title}
                    >
                      {title}
                    </div>
                    <div
                      style={{
                        fontSize: '0.75rem',
                        color: '#94a3b8',
                        marginTop: '4px',
                      }}
                    >
                      {subtitle}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div style={{ fontSize: '0.8rem', color: '#64748b' }}>
              No open ports detected
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default AttackSurfaceGraph;
