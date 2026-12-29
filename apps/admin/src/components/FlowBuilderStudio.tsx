'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  addEdge,
  applyEdgeChanges,
  applyNodeChanges,
  type Connection,
  type Edge,
  type EdgeChange,
  type Node,
  type NodeChange,
  type NodeProps,
  type NodeTypes,
} from '@xyflow/react';
import { cloneBlueprintToFlow } from '@frown-detector/flow-engine/blueprints';
import {
  ChallengeMagicLinkConfigSchema,
  STEPUP_CONFIG_PROVIDERS,
  STEPUP_NODE_TYPE_MAP,
  type FlowEdge,
  type FlowGraphDocument,
  type FlowNode,
  type FlowNodeType,
} from '@frown-detector/shared-types';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Copy,
  History,
  LayoutTemplate,
  Lock,
  Plus,
  RotateCcw,
  Save,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { useAdmin } from './AdminContext';
import { ErrorBoundary } from './ErrorBoundary';
import type { FlowVersionSummary } from '@/lib/api-client';
import {
  ADMIN_FLOW_BLUEPRINTS,
  CATEGORY_META,
  FLOW_NODE_CATALOG,
  PALETTE_GROUPS,
  VELOCITY_GATE_DIMENSIONS,
  findPrototypePollutionKey,
  getOutgoingHandlesForNode,
  isTriggerNodeType,
  safeParseFlowJson,
  validateFlowBrowserSafe,
  type AdminFlowBlueprintDefinition,
  type ClientFlowValidationResult,
} from '@/lib/flow-catalog';
import {
  canCreateOrCloneBlueprints,
  canEditFlows,
  canPublishFlows,
  canRollbackFlow,
  canSaveShadowOrDraft,
  canViewBlueprints,
} from '@/lib/rbac';

// ---------------------------------------------------------------------------
// React Flow Custom Node Renderer
// ---------------------------------------------------------------------------

interface FlowCanvasNodeData extends Record<string, unknown> {
  flowNode: FlowNode;
  isEntry: boolean;
  hasError: boolean;
  handles: string[];
}

type FlowCanvasNode = Node<FlowCanvasNodeData, 'fdNode'>;

function FdFlowNode({ data, selected }: NodeProps<FlowCanvasNode>) {
  const { flowNode, isEntry, hasError, handles } = data;
  const meta = FLOW_NODE_CATALOG[flowNode.type];
  const catStyle = meta ? CATEGORY_META[meta.category] : CATEGORY_META.condition;

  return (
    <div
      className={`fd-rf-node${selected ? ' fd-rf-node--selected' : ''}${
        hasError ? ' fd-rf-node--error' : ''
      }`}
      style={{
        borderColor: hasError ? '#da1e28' : selected ? catStyle.color : catStyle.border,
        background: '#ffffff',
      }}
    >
      {!isEntry && (
        <Handle type="target" position={Position.Left} id="in" className="fd-rf-handle" />
      )}

      <div
        className="fd-rf-node__header"
        style={{ background: catStyle.bg, color: catStyle.color }}
      >
        <span className="fd-rf-node__cat">
          {isEntry ? 'ENTRY · ' : ''}
          {meta ? catStyle.label : 'NODE'}
        </span>
        {hasError && <AlertTriangle size={13} />}
      </div>

      <div className="fd-rf-node__body">
        <strong className="fd-rf-node__title">{flowNode.label}</strong>
        <code className="fd-rf-node__type">{flowNode.type}</code>
      </div>

      {handles.length > 0 && (
        <div className="fd-rf-node__handles">
          {handles.map((handle) => (
            <div key={handle} className="fd-rf-node__handle-row">
              <span className="fd-mono">{handle}</span>
              <Handle
                type="source"
                position={Position.Right}
                id={handle}
                className="fd-rf-handle fd-rf-handle--inline"
              />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

const NODE_TYPES: NodeTypes = {
  fdNode: FdFlowNode,
};

// ---------------------------------------------------------------------------
// Defensive Graph <-> React Flow Converters
// ---------------------------------------------------------------------------

function toCanvasNodes(
  graph: FlowGraphDocument,
  errorNodeIds: Set<string>
): FlowCanvasNode[] {
  const safeNodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  return safeNodes
    .filter((n): n is FlowNode => Boolean(n && typeof n.id === 'string' && n.id.length > 0))
    .map((n) => ({
      id: n.id,
      type: 'fdNode' as const,
      position: {
        x: n.position && Number.isFinite(n.position.x) ? n.position.x : 0,
        y: n.position && Number.isFinite(n.position.y) ? n.position.y : 0,
      },
      data: {
        flowNode: n,
        isEntry: n.id === graph.entryNodeId,
        hasError: errorNodeIds.has(n.id),
        handles: getOutgoingHandlesForNode(n),
      },
    }));
}

function toCanvasEdges(graph: FlowGraphDocument): Edge[] {
  const safeEdges = Array.isArray(graph.edges) ? graph.edges : [];
  return safeEdges
    .filter((e): e is FlowEdge => Boolean(e && e.id && e.source && e.target))
    .map((e) => ({
      id: e.id,
      source: e.source,
      sourceHandle: e.sourceHandle || 'next',
      target: e.target,
      label: e.sourceHandle,
      type: 'smoothstep',
      animated: false,
      style: { stroke: '#6f7782', strokeWidth: 1.5 },
      labelStyle: { fontSize: 10, fontFamily: 'monospace', fill: '#374151' },
    }));
}

function createDefaultGraph(): FlowGraphDocument {
  return cloneBlueprintToFlow(ADMIN_FLOW_BLUEPRINTS[0].graph, {
    flowId: 'flow_new_draft',
    name: 'New Draft Policy Graph',
    version: 1,
  });
}

// ---------------------------------------------------------------------------
// Main Studio Component
// ---------------------------------------------------------------------------

export function FlowBuilderStudio() {
  const { api, subject, session, activeTenant } = useAdmin();

  const [versions, setVersions] = useState<FlowVersionSummary[]>([]);
  const [selectedVersionId, setSelectedVersionId] = useState<string | null>(null);
  const [graph, setGraph] = useState<FlowGraphDocument>(() => createDefaultGraph());
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [paletteFilter, setPaletteFilter] = useState('');
  const [configDraft, setConfigDraft] = useState('{}');
  const [configError, setConfigError] = useState<string | null>(null);

  const [validation, setValidation] = useState<ClientFlowValidationResult>(() =>
    validateFlowBrowserSafe(createDefaultGraph())
  );
  const [validating, setValidating] = useState(false);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const [showBlueprints, setShowBlueprints] = useState(false);
  const [showJsonModal, setShowJsonModal] = useState(false);
  const [rawJsonInput, setRawJsonInput] = useState('');
  const [jsonImportError, setJsonImportError] = useState<string | null>(null);
  const [confirmUrlDraft, setConfirmUrlDraft] = useState('');
  const [confirmUrlError, setConfirmUrlError] = useState<string | null>(null);
  const flowLoadSeqRef = useRef(0);
  const lastConfigNodeIdRef = useRef<string | null>(null);

  const tenantId = activeTenant?.id ?? null;
  const projectId = activeTenant?.projectId ?? null;

  const allowEdit = canEditFlows(subject, tenantId);
  const allowSaveDraftOrShadow = canSaveShadowOrDraft(subject, tenantId);
  const allowPublish = canPublishFlows(subject, tenantId);
  const allowRollback = canRollbackFlow(subject, tenantId);
  const allowViewBlueprints = canViewBlueprints(subject);
  const allowCloneBlueprint = canCreateOrCloneBlueprints(subject);
  const canOpenStudio = allowEdit || allowViewBlueprints;

  const loadFlows = useCallback(async () => {
    const seq = ++flowLoadSeqRef.current;
    if (!projectId || !canOpenStudio) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const list = await api.listFlowVersions(projectId);
      if (seq !== flowLoadSeqRef.current) return;
      setVersions(list);
      const preferred =
        list.find((v) => v.status === 'published') ?? list[0] ?? null;
      if (preferred) {
        setSelectedVersionId(preferred.id);
        setGraph(structuredClone(preferred.graph));
      } else {
        setSelectedVersionId(null);
        setGraph(createDefaultGraph());
      }
      lastConfigNodeIdRef.current = null;
      setSelectedNodeId(null);
    } catch (err) {
      if (seq !== flowLoadSeqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load flows.');
    } finally {
      if (seq === flowLoadSeqRef.current) setLoading(false);
    }
  }, [api, projectId, canOpenStudio]);

  useEffect(() => {
    void loadFlows();
  }, [loadFlows]);

  // Live validation (browser-safe immediate + server flow-engine confirmation)
  useEffect(() => {
    const localResult = validateFlowBrowserSafe(graph, activeTenant?.enabledProviders);
    setValidation(localResult);

    let cancelled = false;
    setValidating(true);
    const timer = setTimeout(() => {
      api
        .validateFlowRemote(graph, activeTenant?.enabledProviders)
        .then((remote) => {
          if (!cancelled) setValidation(remote);
        })
        .catch(() => {
          // keep local browser-safe result on network error
        })
        .finally(() => {
          if (!cancelled) setValidating(false);
        });
    }, 150);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [api, graph, activeTenant?.enabledProviders]);

  const errorNodeIds = useMemo(() => {
    const set = new Set<string>();
    for (const issue of validation.issues) {
      if (issue.nodeId) set.add(issue.nodeId);
    }
    return set;
  }, [validation.issues]);

  const rfNodes = useMemo(() => toCanvasNodes(graph, errorNodeIds), [graph, errorNodeIds]);
  const rfEdges = useMemo(() => toCanvasEdges(graph), [graph]);

  const selectedNode = useMemo(
    () => graph.nodes.find((n) => n.id === selectedNodeId) ?? null,
    [graph.nodes, selectedNodeId]
  );

  useEffect(() => {
    if (!selectedNode) {
      lastConfigNodeIdRef.current = null;
      return;
    }
    if (lastConfigNodeIdRef.current !== selectedNode.id) {
      lastConfigNodeIdRef.current = selectedNode.id;
      setConfigDraft(JSON.stringify(selectedNode.config ?? {}, null, 2));
      setConfigError(null);
      setConfirmUrlDraft(
        typeof selectedNode.config?.confirmUrlBase === 'string'
          ? selectedNode.config.confirmUrlBase
          : ''
      );
      setConfirmUrlError(null);
    }
  }, [selectedNode]);

  const handleNodesChange = useCallback(
    (changes: NodeChange<FlowCanvasNode>[]) => {
      if (!allowEdit) return;
      setGraph((prev) => {
        const updatedRf = applyNodeChanges(changes, toCanvasNodes(prev, errorNodeIds));
        const posById = new Map(updatedRf.map((n) => [n.id, n.position]));
        const remainingIds = new Set(updatedRf.map((n) => n.id));
        const nextNodes = prev.nodes
          .filter((n) => remainingIds.has(n.id))
          .map((n) => ({
            ...n,
            position: posById.get(n.id) ?? n.position,
          }));
        const nextEdges = prev.edges.filter(
          (e) => remainingIds.has(e.source) && remainingIds.has(e.target)
        );
        return { ...prev, nodes: nextNodes, edges: nextEdges };
      });
    },
    [allowEdit, errorNodeIds]
  );

  const handleEdgesChange = useCallback(
    (changes: EdgeChange<Edge>[]) => {
      if (!allowEdit) return;
      setGraph((prev) => {
        const updated = applyEdgeChanges(changes, toCanvasEdges(prev));
        return {
          ...prev,
          edges: updated.map((e) => ({
            id: e.id,
            source: e.source,
            sourceHandle: e.sourceHandle ?? 'next',
            target: e.target,
          })),
        };
      });
    },
    [allowEdit]
  );

  const handleConnect = useCallback(
    (connection: Connection) => {
      if (!allowEdit || !connection.source || !connection.target) return;
      const sourceHandle = connection.sourceHandle ?? 'next';
      setGraph((prev) => {
        const edgeId = `e_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
        const filtered = prev.edges.filter(
          (e) => !(e.source === connection.source && e.sourceHandle === sourceHandle)
        );
        const nextEdge: FlowEdge = {
          id: edgeId,
          source: connection.source,
          sourceHandle,
          target: connection.target,
        };
        const merged = addEdge(
          {
            id: edgeId,
            source: nextEdge.source,
            sourceHandle: nextEdge.sourceHandle,
            target: nextEdge.target,
          },
          toCanvasEdges({ ...prev, edges: filtered })
        );
        return {
          ...prev,
          edges: merged.map((e) => ({
            id: e.id,
            source: e.source,
            sourceHandle: e.sourceHandle ?? 'next',
            target: e.target,
          })),
        };
      });
    },
    [allowEdit]
  );

  const addNodeFromPalette = (type: FlowNodeType) => {
    if (!allowEdit) return;
    const meta = FLOW_NODE_CATALOG[type];
    const id = `${type.slice(0, 8)}_${Date.now().toString(36).slice(-4)}`;
    const offset = (graph.nodes.length % 5) * 40;
    const newNode: FlowNode = {
      id,
      type,
      label: meta.title,
      position: { x: 260 + offset, y: 120 + offset },
      config: structuredClone(meta.defaultConfig),
    };
    setGraph((prev) => ({
      ...prev,
      nodes: [...prev.nodes, newNode],
    }));
    setSelectedNodeId(id);
    setStatusNotice(`Added node "${meta.title}" (${id}). Connect handles to validate.`);
  };

  const deleteSelectedNode = () => {
    if (!allowEdit || !selectedNodeId) return;
    setGraph((prev) => ({
      ...prev,
      nodes: prev.nodes.filter((n) => n.id !== selectedNodeId),
      edges: prev.edges.filter(
        (e) => e.source !== selectedNodeId && e.target !== selectedNodeId
      ),
    }));
    setSelectedNodeId(null);
  };

  const applyConfigJson = () => {
    if (!allowEdit || !selectedNodeId) return;
    try {
      const parsed: unknown = JSON.parse(configDraft);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setConfigError('Node config must be a JSON object.');
        return;
      }
      const protoKey = findPrototypePollutionKey(parsed);
      if (protoKey) {
        setConfigError(`Prototype pollution blocked: forbidden key "${protoKey}" detected.`);
        return;
      }
      setGraph((prev) => ({
        ...prev,
        nodes: prev.nodes.map((n) =>
          n.id === selectedNodeId ? { ...n, config: parsed as Record<string, unknown> } : n
        ),
      }));
      const nextUrl = (parsed as Record<string, unknown>).confirmUrlBase;
      if (typeof nextUrl === 'string') {
        setConfirmUrlDraft(nextUrl);
        setConfirmUrlError(null);
      }
      setConfigError(null);
      setStatusNotice(`Updated config for ${selectedNodeId}.`);
    } catch (err) {
      setConfigError(err instanceof Error ? err.message : 'Invalid JSON.');
    }
  };

  const updateSelectedNodeConfig = (patch: Record<string, unknown>) => {
    if (!allowEdit || !selectedNodeId) return;
    setGraph((prev) => {
      let nextDraft: string | null = null;
      const nextNodes = prev.nodes.map((n) => {
        if (n.id !== selectedNodeId) return n;
        const merged = { ...(n.config ?? {}), ...patch };
        nextDraft = JSON.stringify(merged, null, 2);
        return { ...n, config: merged };
      });
      if (nextDraft !== null) {
        setConfigDraft(nextDraft);
        setConfigError(null);
      }
      return { ...prev, nodes: nextNodes };
    });
  };

  const handleCloneBlueprint = (bp: AdminFlowBlueprintDefinition) => {
    if (!allowCloneBlueprint) return;
    const cloned = cloneBlueprintToFlow(bp.graph, {
      flowId: `flow_${activeTenant?.slug ?? 'client'}_${bp.id.replace(/-/g, '_')}`,
      name: `${activeTenant?.name ?? 'Client'} — ${bp.name}`,
      version: (versions[0]?.version ?? 0) + 1,
    });
    setGraph(cloned);
    lastConfigNodeIdRef.current = null;
    setSelectedNodeId(null);
    setShowBlueprints(false);
    setStatusNotice(`Deep-cloned blueprint "${bp.name}" into editable draft (source blueprint untouched).`);
  };

  const handleSaveLifecycle = async (targetStatus: 'draft' | 'shadow' | 'published') => {
    if (!projectId) return;
    if (targetStatus === 'published' && !allowPublish) return;
    if ((targetStatus === 'draft' || targetStatus === 'shadow') && !allowSaveDraftOrShadow) return;

    if (targetStatus !== 'draft' && !validation.valid) {
      setError('Cannot move to Shadow or Published until all validation errors are resolved.');
      return;
    }

    setSaving(true);
    setError(null);
    setStatusNotice(null);
    try {
      const saved = await api.saveFlowVersion({
        projectId,
        graph,
        targetStatus,
        updatedBy: session?.email ?? 'admin@local',
      });
      const updatedList = await api.listFlowVersions(projectId);
      setVersions(updatedList);
      setSelectedVersionId(saved.id);
      setGraph(structuredClone(saved.graph));
      setStatusNotice(
        `Saved v${saved.version} as ${targetStatus.toUpperCase()}${
          saved.compiledHash ? ` (${saved.compiledHash.slice(0, 10)}…)` : ''
        }.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save flow version.');
    } finally {
      setSaving(false);
    }
  };

  const handleRollback = async (versionId: string) => {
    if (!projectId || !allowRollback) return;
    setSaving(true);
    setError(null);
    try {
      const rolled = await api.rollbackFlowVersion(projectId, versionId);
      const updatedList = await api.listFlowVersions(projectId);
      setVersions(updatedList);
      setSelectedVersionId(rolled.id);
      setGraph(structuredClone(rolled.graph));
      setStatusNotice(`Rolled back active flow to v${rolled.version} (published).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rollback failed.');
    } finally {
      setSaving(false);
    }
  };

  const handleImportJson = () => {
    const parsed = safeParseFlowJson(rawJsonInput);
    if (!parsed.ok) {
      setJsonImportError(parsed.error);
      return;
    }
    const candidate = parsed.data as Partial<FlowGraphDocument>;
    const protoKey = findPrototypePollutionKey(candidate);
    if (protoKey) {
      setJsonImportError(
        `Prototype pollution blocked: forbidden key "${protoKey}" detected in imported JSON.`
      );
      return;
    }
    if (!Array.isArray(candidate.nodes) || !Array.isArray(candidate.edges)) {
      setJsonImportError('Imported JSON must contain "nodes" and "edges" arrays.');
      return;
    }
    const nextCheck = validateFlowBrowserSafe(candidate, activeTenant?.enabledProviders);
    setValidation(nextCheck);
    lastConfigNodeIdRef.current = null;
    setSelectedNodeId(null);
    setGraph({
      schemaVersion: '1.0',
      flowId: typeof candidate.flowId === 'string' && candidate.flowId ? candidate.flowId : 'imported_flow',
      version: typeof candidate.version === 'number' && Number.isFinite(candidate.version) ? candidate.version : 1,
      name: typeof candidate.name === 'string' && candidate.name ? candidate.name : 'Imported Flow',
      entryNodeId: typeof candidate.entryNodeId === 'string' ? candidate.entryNodeId : '',
      maxSteps: typeof candidate.maxSteps === 'number' && Number.isFinite(candidate.maxSteps) ? candidate.maxSteps : 25,
      nodes: candidate.nodes as FlowNode[],
      edges: candidate.edges as FlowEdge[],
    });
    setJsonImportError(null);
    setShowJsonModal(false);
    setStatusNotice(
      nextCheck.valid
        ? 'Imported valid Policy Graph JSON.'
        : `Imported graph with ${nextCheck.issues.length} validation issue(s) — fix before publishing.`
    );
  };

  if (!canOpenStudio) {
    return (
      <section className="fd-card fd-restricted" data-testid="flows-restricted">
        <Lock size={24} />
        <h2>Flow Builder Restricted</h2>
        <p className="fd-muted">
          Your role ({subject.role}) cannot access the Flow Builder Studio. Ask an agency owner or
          enable <code>can_edit_flows</code> for this client admin.
        </p>
      </section>
    );
  }

  const activeVersion = versions.find((v) => v.id === selectedVersionId) ?? null;

  return (
    <div className="fd-page">
      <div className="fd-page__header">
        <div>
          <h1 className="fd-page__title">Visual Flow Builder Studio</h1>
          <p className="fd-page__subtitle">
            {activeTenant?.name ?? 'Tenant'} · 27-node Policy Graph DAG ·{' '}
            {allowPublish
              ? 'Draft / Shadow / Publish enabled'
              : allowSaveDraftOrShadow
              ? 'Draft / Shadow only (publish restricted)'
              : 'Read-only Blueprint viewer'}
          </p>
        </div>

        <div className="fd-toolbar">
          {allowViewBlueprints && (
            <button
              type="button"
              className="fd-btn fd-btn--secondary"
              onClick={() => setShowBlueprints(true)}
            >
              <LayoutTemplate size={15} />
              Blueprints
            </button>
          )}
          <button
            type="button"
            className="fd-btn fd-btn--secondary"
            onClick={() => {
              setRawJsonInput(JSON.stringify(graph, null, 2));
              setJsonImportError(null);
              setShowJsonModal(true);
            }}
          >
            <Code2 size={15} />
            JSON DSL
          </button>

          {allowSaveDraftOrShadow && (
            <>
              <button
                type="button"
                className="fd-btn fd-btn--secondary"
                disabled={saving}
                onClick={() => void handleSaveLifecycle('draft')}
              >
                <Save size={15} />
                Save Draft
              </button>
              <button
                type="button"
                className="fd-btn fd-btn--warning"
                disabled={saving || !validation.valid}
                onClick={() => void handleSaveLifecycle('shadow')}
              >
                Run Shadow Mode
              </button>
            </>
          )}

          {allowPublish && (
            <button
              type="button"
              className="fd-btn fd-btn--primary"
              data-testid="flow-publish-btn"
              disabled={saving || !validation.valid}
              onClick={() => void handleSaveLifecycle('published')}
            >
              <ShieldCheck size={15} />
              Publish Live
            </button>
          )}
        </div>
      </div>

      {/* Live Validation Diagnostics Banner */}
      <div
        role="status"
        className={`fd-banner ${validation.valid ? 'fd-banner--success' : 'fd-banner--error'}`}
        data-testid="flow-validation-banner"
      >
        <div className="fd-banner__content">
          {validation.valid ? <CheckCircle2 size={18} /> : <AlertTriangle size={18} />}
          <div>
            <strong>
              {validation.valid
                ? `DAG Valid · Max depth ${validation.maxDepth}/${graph.maxSteps}`
                : `${validation.issues.length} Validation Issue(s) Detected`}
            </strong>
            <span className="fd-ml-xs fd-mono fd-text-sm">
              ({validating ? 'checking…' : validation.source}
              {validation.compiledHash ? ` · sha256:${validation.compiledHash.slice(0, 10)}` : ''})
            </span>
          </div>
        </div>
        {!validation.valid && (
          <ul className="fd-issue-list">
            {validation.issues.slice(0, 6).map((issue, idx) => (
              <li key={`${issue.code}-${idx}`}>
                <button
                  type="button"
                  className="fd-issue-btn"
                  onClick={() => issue.nodeId && setSelectedNodeId(issue.nodeId)}
                >
                  <code className="fd-mono">{issue.code}</code> — {issue.message}
                </button>
              </li>
            ))}
            {validation.issues.length > 6 && (
              <li className="fd-muted">…and {validation.issues.length - 6} more issue(s)</li>
            )}
          </ul>
        )}
      </div>

      {error && (
        <div role="alert" className="fd-banner fd-banner--error">
          <AlertTriangle size={16} />
          <span>{error}</span>
        </div>
      )}

      {statusNotice && (
        <div role="status" className="fd-banner fd-banner--info">
          <span>{statusNotice}</span>
        </div>
      )}

      {/* Version Lifecycle & 1-Click Rollback Strip */}
      <div className="fd-card fd-version-bar">
        <div className="fd-version-bar__left">
          <History size={16} />
          <strong>Versions:</strong>
          <div className="fd-pill-row">
            {versions.map((ver) => (
              <div key={ver.id} className="fd-version-chip">
                <button
                  type="button"
                  className={`fd-pill fd-pill--btn${
                    selectedVersionId === ver.id ? ' fd-pill--active' : ''
                  }`}
                  onClick={() => {
                    setSelectedVersionId(ver.id);
                    setGraph(structuredClone(ver.graph));
                    lastConfigNodeIdRef.current = null;
                    setSelectedNodeId(null);
                  }}
                >
                  v{ver.version} · {ver.status}
                </button>
                {allowRollback && ver.status === 'archived' && (
                  <button
                    type="button"
                    className="fd-icon-btn"
                    title={`Rollback to v${ver.version}`}
                    aria-label={`Rollback to version ${ver.version}`}
                    disabled={saving}
                    onClick={() => void handleRollback(ver.id)}
                  >
                    <RotateCcw size={13} />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
        {activeVersion && (
          <span className="fd-muted fd-text-sm fd-mono">
            updated by {activeVersion.updatedBy}
          </span>
        )}
      </div>

      {/* Main 3-Column Studio */}
      {loading ? (
        <div className="fd-card fd-loading-state">Loading Policy Graph studio…</div>
      ) : (
        <div className="fd-studio">
          {/* 27-Node Categorized Palette */}
          <aside className="fd-card fd-palette" aria-label="27-node palette">
            <h2 className="fd-panel-title">Node Palette (27)</h2>
            <input
              type="search"
              className="fd-input fd-mb-sm"
              placeholder="Filter nodes…"
              value={paletteFilter}
              onChange={(e) => setPaletteFilter(e.target.value)}
            />
            <div className="fd-palette__groups">
              {PALETTE_GROUPS.map((group) => {
                const cat = CATEGORY_META[group.category];
                const q = paletteFilter.trim().toLowerCase();
                const items = group.types.filter((t) => {
                  const meta = FLOW_NODE_CATALOG[t];
                  return (
                    !q ||
                    t.toLowerCase().includes(q) ||
                    meta.title.toLowerCase().includes(q)
                  );
                });
                if (items.length === 0) return null;
                return (
                  <div key={group.category} className="fd-palette__group">
                    <h3 className="fd-palette__cat" style={{ color: cat.color }}>
                      {cat.label} ({items.length})
                    </h3>
                    {items.map((type) => {
                      const meta = FLOW_NODE_CATALOG[type];
                      return (
                        <button
                          key={type}
                          type="button"
                          className="fd-palette__item"
                          disabled={!allowEdit}
                          onClick={() => addNodeFromPalette(type)}
                          title={meta.description}
                        >
                          <Plus size={13} />
                          <div>
                            <strong>{meta.title}</strong>
                            <code className="fd-mono">{type}</code>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                );
              })}
            </div>
          </aside>

          {/* @xyflow/react DAG Canvas protected by ErrorBoundary */}
          <div className="fd-card fd-canvas-wrap">
            <ErrorBoundary
              title="Flow Canvas recovered from a malformed graph"
              onReset={() => setGraph(createDefaultGraph())}
            >
              <ReactFlow
                nodes={rfNodes}
                edges={rfEdges}
                nodeTypes={NODE_TYPES}
                onNodesChange={handleNodesChange}
                onEdgesChange={handleEdgesChange}
                onConnect={handleConnect}
                onNodeClick={(_evt, node) => setSelectedNodeId(node.id)}
                onPaneClick={() => setSelectedNodeId(null)}
                nodesDraggable={allowEdit}
                nodesConnectable={allowEdit}
                elementsSelectable
                fitView
                proOptions={{ hideAttribution: true }}
              >
                <Background gap={18} size={1} color="#e5e7eb" />
                <Controls />
                <MiniMap zoomable pannable />
              </ReactFlow>
            </ErrorBoundary>
          </div>

          {/* Node Config Inspector */}
          <aside className="fd-card fd-inspector" aria-label="Node config inspector">
            <h2 className="fd-panel-title">Node Inspector</h2>
            {!selectedNode ? (
              <p className="fd-muted">
                Click any node on the canvas to inspect its handles, config schema, and entry
                designation.
              </p>
            ) : (
              <div className="fd-stack">
                <div>
                  <span className="fd-meta-label">Node ID</span>
                  <code className="fd-mono">{selectedNode.id}</code>
                </div>
                <div>
                  <span className="fd-meta-label">Type</span>
                  <code className="fd-mono">{selectedNode.type}</code>
                </div>

                <label className="fd-control-group">
                  <span className="fd-control-label">Label</span>
                  <input
                    type="text"
                    className="fd-input"
                    disabled={!allowEdit}
                    value={selectedNode.label}
                    onChange={(e) => {
                      const val = e.target.value;
                      setGraph((prev) => ({
                        ...prev,
                        nodes: prev.nodes.map((n) =>
                          n.id === selectedNode.id ? { ...n, label: val } : n
                        ),
                      }));
                    }}
                  />
                </label>

                {allowEdit && isTriggerNodeType(selectedNode.type) && (
                  <button
                    type="button"
                    className="fd-btn fd-btn--secondary"
                    disabled={graph.entryNodeId === selectedNode.id}
                    onClick={() =>
                      setGraph((prev) => ({ ...prev, entryNodeId: selectedNode.id }))
                    }
                  >
                    {graph.entryNodeId === selectedNode.id
                      ? 'Current Entry Node'
                      : 'Set as Entry Node'}
                  </button>
                )}

                {selectedNode.type === 'verified_agent_branch' && (
                  <label className="fd-checkbox-inline" data-testid="inspector-verified-agent-strict">
                    <input
                      type="checkbox"
                      disabled={!allowEdit}
                      checked={Boolean(selectedNode.config?.enforceStrictRateLimit)}
                      onChange={(e) =>
                        updateSelectedNodeConfig({ enforceStrictRateLimit: e.target.checked })
                      }
                    />
                    <span>enforceStrictRateLimit</span>
                  </label>
                )}

                {selectedNode.type === STEPUP_NODE_TYPE_MAP.MAGIC_LINK && (
                  <div className="fd-stack-sm" data-testid="inspector-magic-link-fields">
                    <label className="fd-control-group">
                      <span className="fd-control-label">TTL (seconds, 60–900)</span>
                      <input
                        type="number"
                        className="fd-input"
                        min={60}
                        max={900}
                        disabled={!allowEdit}
                        value={
                          typeof selectedNode.config?.ttlSec === 'number' &&
                          Number.isFinite(selectedNode.config.ttlSec)
                            ? selectedNode.config.ttlSec
                            : 600
                        }
                        onChange={(e) => {
                          const parsed = Number(e.target.value);
                          if (Number.isFinite(parsed)) {
                            const clamped = Math.min(900, Math.max(60, Math.round(parsed)));
                            updateSelectedNodeConfig({
                              provider: STEPUP_CONFIG_PROVIDERS.MAGIC_LINK,
                              ttlSec: clamped,
                            });
                          }
                        }}
                      />
                    </label>
                    <label className="fd-control-group">
                      <span className="fd-control-label">Confirm URL Base (OOB Magic-Link)</span>
                      <input
                        type="url"
                        className="fd-input fd-mono"
                        placeholder="https://client.ru/confirm"
                        disabled={!allowEdit}
                        value={confirmUrlDraft}
                        onChange={(e) => {
                          const nextVal = e.target.value;
                          setConfirmUrlDraft(nextVal);
                          const check =
                            ChallengeMagicLinkConfigSchema.shape.confirmUrlBase.safeParse(nextVal);
                          if (!check.success) {
                            setConfirmUrlError(
                              'Must be empty or a valid https:// URL without userinfo or private/loopback hosts.'
                            );
                            return;
                          }
                          setConfirmUrlError(null);
                          updateSelectedNodeConfig({
                            provider: STEPUP_CONFIG_PROVIDERS.MAGIC_LINK,
                            confirmUrlBase: nextVal,
                          });
                        }}
                      />
                      {confirmUrlError && (
                        <span role="alert" className="fd-text-danger fd-text-sm">
                          {confirmUrlError}
                        </span>
                      )}
                    </label>
                  </div>
                )}

                {selectedNode.type === 'velocity_gate' && (
                  <div className="fd-stack-sm" data-testid="inspector-velocity-gate-fields">
                    <label className="fd-control-group">
                      <span className="fd-control-label">Velocity Dimension</span>
                      <select
                        className="fd-select"
                        disabled={!allowEdit}
                        value={
                          typeof selectedNode.config?.dimension === 'string'
                            ? selectedNode.config.dimension
                            : 'phone_hash'
                        }
                        onChange={(e) =>
                          updateSelectedNodeConfig({ dimension: e.target.value })
                        }
                      >
                        {VELOCITY_GATE_DIMENSIONS.map((dim) => (
                          <option key={dim} value={dim}>
                            {dim}
                          </option>
                        ))}
                      </select>
                    </label>
                    <div className="fd-grid-2">
                      <label className="fd-control-group">
                        <span className="fd-control-label">Limit</span>
                        <input
                          type="number"
                          className="fd-input"
                          min={1}
                          disabled={!allowEdit}
                          value={
                            typeof selectedNode.config?.limit === 'number' &&
                            Number.isFinite(selectedNode.config.limit)
                              ? selectedNode.config.limit
                              : 2
                          }
                          onChange={(e) => {
                            const parsed = Number(e.target.value);
                            if (Number.isFinite(parsed) && parsed >= 1) {
                              updateSelectedNodeConfig({ limit: Math.round(parsed) });
                            }
                          }}
                        />
                      </label>
                      <label className="fd-control-group">
                        <span className="fd-control-label">Window (s)</span>
                        <input
                          type="number"
                          className="fd-input"
                          min={1}
                          disabled={!allowEdit}
                          value={
                            typeof selectedNode.config?.windowSec === 'number' &&
                            Number.isFinite(selectedNode.config.windowSec)
                              ? selectedNode.config.windowSec
                              : 86400
                          }
                          onChange={(e) => {
                            const parsed = Number(e.target.value);
                            if (Number.isFinite(parsed) && parsed >= 1) {
                              updateSelectedNodeConfig({ windowSec: Math.round(parsed) });
                            }
                          }}
                        />
                      </label>
                    </div>
                  </div>
                )}

                <label className="fd-control-group">
                  <span className="fd-control-label">Config JSON (Zod-validated)</span>
                  <textarea
                    className="fd-textarea fd-mono"
                    rows={8}
                    disabled={!allowEdit}
                    value={configDraft}
                    onChange={(e) => setConfigDraft(e.target.value)}
                  />
                </label>
                {configError && <p className="fd-text-danger fd-text-sm">{configError}</p>}

                {allowEdit && (
                  <div className="fd-btn-row">
                    <button
                      type="button"
                      className="fd-btn fd-btn--primary"
                      onClick={applyConfigJson}
                    >
                      Apply Config
                    </button>
                    <button
                      type="button"
                      className="fd-btn fd-btn--danger"
                      onClick={deleteSelectedNode}
                    >
                      <Trash2 size={14} />
                      Delete
                    </button>
                  </div>
                )}
              </div>
            )}
          </aside>
        </div>
      )}

      {/* Blueprint Gallery Modal */}
      {showBlueprints && (
        <div className="fd-modal-backdrop" role="dialog" aria-modal="true" aria-label="Flow Blueprint Gallery">
          <div className="fd-modal">
            <div className="fd-modal__header">
              <h2>Agency CPA Blueprints ({ADMIN_FLOW_BLUEPRINTS.length})</h2>
              <button
                type="button"
                className="fd-icon-btn"
                aria-label="Close blueprints modal"
                onClick={() => setShowBlueprints(false)}
              >
                <X size={18} />
              </button>
            </div>
            <p className="fd-muted fd-mb-sm">
              Cloning performs a strict deep copy via <code>cloneBlueprintToFlow()</code> — editing
              never mutates the source blueprint.
            </p>
            <div className="fd-grid-2">
              {ADMIN_FLOW_BLUEPRINTS.map((bp) => (
                <article key={bp.id} className="fd-subcard">
                  <div className="fd-subcard__top">
                    <strong>{bp.name}</strong>
                    <span className="fd-badge fd-badge--neutral">{bp.category}</span>
                  </div>
                  <p className="fd-muted fd-text-sm">{bp.description}</p>
                  <div className="fd-pill-row">
                    <span className="fd-pill">{bp.graph.nodes.length} nodes</span>
                    <span className="fd-pill">{bp.graph.edges.length} edges</span>
                    {bp.requiredProviders.length > 0 ? (
                      bp.requiredProviders.map((p) => (
                        <span key={p} className="fd-pill fd-mono">
                          {p}
                        </span>
                      ))
                    ) : (
                      <span className="fd-pill">No external providers</span>
                    )}
                  </div>
                  <button
                    type="button"
                    className="fd-btn fd-btn--primary"
                    disabled={!allowCloneBlueprint}
                    onClick={() => handleCloneBlueprint(bp)}
                  >
                    <Copy size={14} />
                    {allowCloneBlueprint ? 'Clone Blueprint' : 'Clone (Restricted)'}
                  </button>
                </article>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Raw JSON Import/Export Modal */}
      {showJsonModal && (
        <div className="fd-modal-backdrop" role="dialog" aria-modal="true" aria-label="Flow Graph JSON DSL">
          <div className="fd-modal">
            <div className="fd-modal__header">
              <h2>Canonical Policy Graph JSON (v1.0)</h2>
              <button
                type="button"
                className="fd-icon-btn"
                aria-label="Close JSON modal"
                onClick={() => setShowJsonModal(false)}
              >
                <X size={18} />
              </button>
            </div>
            <textarea
              className="fd-textarea fd-mono"
              rows={18}
              value={rawJsonInput}
              readOnly={!allowEdit}
              onChange={(e) => setRawJsonInput(e.target.value)}
              aria-label="Flow JSON editor"
            />
            {jsonImportError && (
              <p role="alert" className="fd-text-danger fd-text-sm">
                {jsonImportError}
              </p>
            )}
            <div className="fd-btn-row fd-mt-sm">
              {allowEdit && (
                <button
                  type="button"
                  className="fd-btn fd-btn--primary"
                  onClick={handleImportJson}
                >
                  Import & Validate JSON
                </button>
              )}
              <button
                type="button"
                className="fd-btn fd-btn--secondary"
                onClick={() => setShowJsonModal(false)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
