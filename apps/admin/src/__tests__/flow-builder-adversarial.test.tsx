import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ALL_FLOW_NODE_TYPES, type FlowGraphDocument, type FlowNode } from '@frown-detector/shared-types';
import { FLOW_BLUEPRINTS, cloneBlueprintToFlow } from '@frown-detector/flow-engine/blueprints';
import { validateFlow } from '@frown-detector/flow-engine/validator';
import {
  ADMIN_FLOW_BLUEPRINTS,
  FLOW_NODE_CATALOG,
  GEO_AGENT_SAFE_BLUEPRINT,
  PALETTE_GROUPS,
  VELOCITY_GATE_DIMENSIONS,
  safeParseFlowJson,
  validateFlowBrowserSafe,
} from '@/lib/flow-catalog';
import { createMockAdminApi } from '@/lib/api-client';
import { AdminProvider } from '@/components/AdminContext';
import { ErrorBoundary } from '@/components/ErrorBoundary';
import { FlowBuilderStudio } from '@/components/FlowBuilderStudio';
import { POST as validateFlowPost } from '@/app/api/flows/validate/route';

function makeValidMinimalGraph(): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: 'flow_min',
    version: 1,
    name: 'Minimal Valid',
    entryNodeId: 't1',
    maxSteps: 10,
    nodes: [
      { id: 't1', type: 'on_form_submit', label: 'Start', position: { x: 0, y: 0 }, config: {} },
      { id: 'a1', type: 'allow_and_gate_pixel', label: 'Allow', position: { x: 200, y: 0 }, config: {} },
    ],
    edges: [{ id: 'e1', source: 't1', sourceHandle: 'next', target: 'a1' }],
  };
}

describe('Flow Catalog & Blueprint Deep-Clone Isolation', () => {
  it('PALETTE_GROUPS covers all 27 canonical node types matching ALL_FLOW_NODE_TYPES', () => {
    const paletteTypes = PALETTE_GROUPS.flatMap((g) => [...g.types]);
    expect(paletteTypes).toHaveLength(27);
    expect(new Set(paletteTypes)).toEqual(new Set(ALL_FLOW_NODE_TYPES));
    for (const t of ALL_FLOW_NODE_TYPES) {
      expect(FLOW_NODE_CATALOG[t], `catalog entry for ${t}`).toBeDefined();
    }
    expect(FLOW_NODE_CATALOG.verified_agent_branch.defaultHandles).toEqual([
      'geo_crawler',
      'ad_verifier',
      'user_action_agent',
      'unverified',
    ]);
    expect(FLOW_NODE_CATALOG.challenge_magic_link.defaultHandles).toEqual(['pass', 'fail', 'timeout']);
    expect(FLOW_NODE_CATALOG.challenge_magic_link.requiredProvider).toBe('magic_link');
    expect(VELOCITY_GATE_DIMENSIONS).toContain('verified_agent');
    expect(VELOCITY_GATE_DIMENSIONS).toContain('agent_assisted_session');
  });

  it('all agency blueprints including Blueprint 5 (geo_agent_safe) pass validation with deterministic compiledHash', () => {
    const hasGeo = ADMIN_FLOW_BLUEPRINTS.some((bp) => bp.category === 'geo_agent_safe');
    expect(hasGeo).toBe(true);
    expect(ADMIN_FLOW_BLUEPRINTS.length).toBeGreaterThanOrEqual(5);

    for (const bp of ADMIN_FLOW_BLUEPRINTS) {
      const browserRes = validateFlowBrowserSafe(bp.graph, bp.requiredProviders);
      expect(browserRes.valid, `browser ${bp.id}: ${JSON.stringify(browserRes.issues)}`).toBe(true);

      const r1 = validateFlow(bp.graph, { enabledProviders: bp.requiredProviders });
      const r2 = validateFlow(bp.graph, { enabledProviders: bp.requiredProviders });
      expect(r1.valid, `${bp.id}: ${JSON.stringify(r1.issues)}`).toBe(true);
      expect(r1.compiledHash).toMatch(/^[a-f0-9]{64}$/);
      expect(r1.compiledHash).toBe(r2.compiledHash);
    }

    const geoCheck = validateFlowBrowserSafe(
      GEO_AGENT_SAFE_BLUEPRINT.graph,
      GEO_AGENT_SAFE_BLUEPRINT.requiredProviders
    );
    expect(geoCheck.valid).toBe(true);
    expect(
      GEO_AGENT_SAFE_BLUEPRINT.graph.nodes.some((n) => n.type === 'verified_agent_branch')
    ).toBe(true);
    expect(
      GEO_AGENT_SAFE_BLUEPRINT.graph.nodes.some((n) => n.type === 'challenge_magic_link')
    ).toBe(true);
    expect(
      GEO_AGENT_SAFE_BLUEPRINT.graph.nodes.some(
        (n) => n.type === 'velocity_gate' && n.config?.dimension === 'verified_agent'
      )
    ).toBe(true);
    expect(
      GEO_AGENT_SAFE_BLUEPRINT.graph.nodes.some(
        (n) => n.type === 'velocity_gate' && n.config?.dimension === 'agent_assisted_session'
      )
    ).toBe(true);
    expect(
      GEO_AGENT_SAFE_BLUEPRINT.graph.nodes.some((n) => n.type === 'utm_source_branch')
    ).toBe(true);
  });

  it('cloneBlueprintToFlow strictly isolates mutations from source blueprints and sibling clones', () => {
    for (const bp of FLOW_BLUEPRINTS) {
      const before = JSON.stringify(bp.graph);
      const cloneA = cloneBlueprintToFlow(bp, { flowId: 'a', name: 'Clone A', version: 2 });
      const cloneB = cloneBlueprintToFlow(bp, { flowId: 'b', name: 'Clone B', version: 3 });

      cloneA.name = 'MUTATED';
      cloneA.nodes[0].label = 'MUTATED_LABEL';
      cloneA.nodes[0].position.x = 99999;
      (cloneA.nodes[0].config as Record<string, unknown>).injected = { nested: true };
      cloneA.edges.pop();

      expect(JSON.stringify(bp.graph)).toBe(before);
      expect(cloneB.name).toBe('Clone B');
      expect(cloneB.nodes[0].label).not.toBe('MUTATED_LABEL');
      expect(cloneB.nodes[0].position.x).not.toBe(99999);
      expect((cloneB.nodes[0].config as Record<string, unknown>).injected).toBeUndefined();
      expect(cloneB.edges.length).toBe(bp.graph.edges.length);
    }
  });
});

describe('Flow Validation Edge Cases, Cycles, Prototype Pollution & Scale', () => {
  it('safeParseFlowJson rejects malformed JSON, empty/non-object values cleanly without throwing', () => {
    expect(safeParseFlowJson('{ nodes: [').ok).toBe(false);
    expect(safeParseFlowJson('null').ok).toBe(false);
    expect(safeParseFlowJson('[]').ok).toBe(false);
    expect(safeParseFlowJson('"hello"').ok).toBe(false);
    expect(safeParseFlowJson('42').ok).toBe(false);
    expect(safeParseFlowJson('{}').ok).toBe(true);
    const emptyCheck = validateFlowBrowserSafe({});
    expect(emptyCheck.valid).toBe(false);
    expect(emptyCheck.issues.length).toBeGreaterThan(0);
  });

  it('detects cyclic graphs (A -> B -> A), self-loops, and diamond back-edges', () => {
    const cycleGraph: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'cyc',
      version: 1,
      name: 'Cycle',
      entryNodeId: 't1',
      maxSteps: 10,
      nodes: [
        { id: 't1', type: 'on_form_submit', label: 'T', position: { x: 0, y: 0 }, config: {} },
        { id: 'a', type: 'global_threat_check', label: 'A', position: { x: 100, y: 0 }, config: {} },
        { id: 'b', type: 'global_threat_check', label: 'B', position: { x: 200, y: 0 }, config: {} },
        { id: 'end', type: 'allow_and_gate_pixel', label: 'End', position: { x: 300, y: 0 }, config: {} },
      ],
      edges: [
        { id: 'e1', source: 't1', sourceHandle: 'next', target: 'a' },
        { id: 'e2', source: 'a', sourceHandle: 'flagged', target: 'b' },
        { id: 'e3', source: 'a', sourceHandle: 'clean', target: 'end' },
        { id: 'e4', source: 'b', sourceHandle: 'flagged', target: 'a' },
        { id: 'e5', source: 'b', sourceHandle: 'clean', target: 'end' },
      ],
    };
    const r = validateFlowBrowserSafe(cycleGraph);
    expect(r.valid).toBe(false);
    expect(r.issues.some((i) => i.code === 'CYCLE_DETECTED')).toBe(true);

    const diamondBack: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'diam',
      version: 1,
      name: 'Diamond Back',
      entryNodeId: 't1',
      maxSteps: 10,
      nodes: [
        { id: 't1', type: 'on_form_submit', label: 'T', position: { x: 0, y: 0 }, config: {} },
        { id: 'b', type: 'global_threat_check', label: 'B', position: { x: 100, y: 0 }, config: {} },
        { id: 'c', type: 'reason_code_match', label: 'C', position: { x: 200, y: 50 }, config: { match: 'any', codes: ['DEC_HONEYPOT_FILLED'] } },
        { id: 'd', type: 'tarpit', label: 'D', position: { x: 300, y: 0 }, config: { delayMs: 1000, powBits: 18 } },
        { id: 'ok', type: 'allow_and_gate_pixel', label: 'OK', position: { x: 300, y: 120 }, config: {} },
      ],
      edges: [
        { id: 'e1', source: 't1', sourceHandle: 'next', target: 'b' },
        { id: 'e2', source: 'b', sourceHandle: 'flagged', target: 'd' },
        { id: 'e3', source: 'b', sourceHandle: 'clean', target: 'c' },
        { id: 'e4', source: 'c', sourceHandle: 'matched', target: 'd' },
        { id: 'e5', source: 'c', sourceHandle: 'unmatched', target: 'ok' },
        { id: 'e6', source: 'd', sourceHandle: 'next', target: 'b' },
      ],
    };
    expect(validateFlowBrowserSafe(diamondBack).issues.some((i) => i.code === 'CYCLE_DETECTED')).toBe(true);
  });

  it('rejects prototype pollution inside node.config in both browser-safe validator and server API route', async () => {
    const polluted = JSON.parse(`{
      "schemaVersion": "1.0",
      "flowId": "p1",
      "version": 1,
      "name": "Polluted",
      "entryNodeId": "t1",
      "maxSteps": 10,
      "nodes": [
        { "id": "t1", "type": "on_form_submit", "label": "T", "position": { "x": 0, "y": 0 }, "config": { "__proto__": { "polluted": true } } },
        { "id": "a1", "type": "allow_and_gate_pixel", "label": "A", "position": { "x": 100, "y": 0 }, "config": {} }
      ],
      "edges": [{ "id": "e1", "source": "t1", "sourceHandle": "next", "target": "a1" }]
    }`);
    expect(({} as { polluted?: boolean }).polluted).toBeUndefined();

    const browserRes = validateFlowBrowserSafe(polluted);
    expect(browserRes.valid).toBe(false);
    expect(browserRes.issues.some((i) => i.message.includes('PROTOTYPE_POLLUTION'))).toBe(true);

    const req = new Request('http://localhost/api/flows/validate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ graph: polluted }),
    });
    const res = await validateFlowPost(req);
    const body = (await res.json()) as { valid: boolean; issues: Array<{ message: string }> };
    expect(res.status).toBe(200);
    expect(body.valid).toBe(false);
    expect(body.issues.some((i) => i.message.includes('PROTOTYPE_POLLUTION'))).toBe(true);
  });

  it('SECURITY: validateFlowBrowserSafe rejects prototype pollution on node root & edge objects too', () => {
    const rootPolluted = JSON.parse(`{
      "schemaVersion": "1.0",
      "flowId": "p2",
      "version": 1,
      "name": "Root Polluted",
      "entryNodeId": "t1",
      "maxSteps": 10,
      "nodes": [
        { "id": "t1", "type": "on_form_submit", "label": "T", "position": { "x": 0, "y": 0 }, "config": {}, "__proto__": { "admin": true } },
        { "id": "a1", "type": "allow_and_gate_pixel", "label": "A", "position": { "x": 100, "y": 0 }, "config": {} }
      ],
      "edges": [{ "id": "e1", "source": "t1", "sourceHandle": "next", "target": "a1" }]
    }`);
    const browserRes = validateFlowBrowserSafe(rootPolluted);
    expect(browserRes.issues.some((i) => i.message.includes('PROTOTYPE_POLLUTION'))).toBe(true);
  });

  it('rejects huge graphs (100+ nodes) cleanly without crashing and flags MAX_NODES_EXCEEDED', () => {
    const nodes: FlowNode[] = [
      { id: 't1', type: 'on_form_submit', label: 'Start', position: { x: 0, y: 0 }, config: {} },
    ];
    for (let i = 0; i < 120; i++) {
      nodes.push({
        id: `n_${i}`,
        type: 'allow_and_gate_pixel',
        label: `Node ${i}`,
        position: { x: (i % 10) * 200, y: Math.floor(i / 10) * 120 },
        config: {},
      });
    }
    const bigGraph: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'big',
      version: 1,
      name: 'Huge 121-node graph',
      entryNodeId: 't1',
      maxSteps: 25,
      nodes,
      edges: [{ id: 'e0', source: 't1', sourceHandle: 'next', target: 'n_0' }],
    };
    const r = validateFlowBrowserSafe(bigGraph);
    expect(r.valid).toBe(false);
    expect(r.issues.some((i) => i.code === 'MAX_NODES_EXCEEDED')).toBe(true);
  });

  it('rejects missing entry, non-trigger entry, unreachable, dead-end, and missing provider config', () => {
    const missingEntry = makeValidMinimalGraph();
    missingEntry.entryNodeId = 'does_not_exist';
    expect(validateFlowBrowserSafe(missingEntry).issues.some((i) => i.code === 'MISSING_ENTRY_NODE')).toBe(true);

    const badEntry = makeValidMinimalGraph();
    badEntry.entryNodeId = 'a1';
    expect(validateFlowBrowserSafe(badEntry).issues.some((i) => i.code === 'INVALID_ENTRY_TYPE')).toBe(true);

    const orphan = makeValidMinimalGraph();
    orphan.nodes.push({
      id: 'dead',
      type: 'global_threat_check',
      label: 'Orphan',
      position: { x: 0, y: 200 },
      config: {},
    });
    const orphanRes = validateFlowBrowserSafe(orphan);
    expect(orphanRes.issues.some((i) => i.code === 'UNREACHABLE_NODE')).toBe(true);
    expect(orphanRes.issues.some((i) => i.code === 'DEAD_END_NODE')).toBe(true);

    const providerGraph: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'prov',
      version: 1,
      name: 'Provider Check',
      entryNodeId: 't1',
      maxSteps: 10,
      nodes: [
        { id: 't1', type: 'on_form_submit', label: 'Start', position: { x: 0, y: 0 }, config: {} },
        { id: 'ch', type: 'challenge_flashcall_sms', label: 'FC', position: { x: 200, y: 0 }, config: { provider: 'flashcall_zvonok', fallbackSms: true, ttlSec: 600 } },
        { id: 'a1', type: 'allow_and_gate_pixel', label: 'Allow', position: { x: 400, y: 0 }, config: {} },
        { id: 'q1', type: 'quarantine_crm', label: 'Q', position: { x: 400, y: 120 }, config: {} },
      ],
      edges: [
        { id: 'e1', source: 't1', sourceHandle: 'next', target: 'ch' },
        { id: 'e2', source: 'ch', sourceHandle: 'pass', target: 'a1' },
        { id: 'e3', source: 'ch', sourceHandle: 'fail', target: 'q1' },
        { id: 'e4', source: 'ch', sourceHandle: 'timeout', target: 'q1' },
      ],
    };
    const res = validateFlowBrowserSafe(providerGraph, ['smartcaptcha']);
    expect(res.issues.some((i) => i.code === 'MISSING_PROVIDER_CONFIG')).toBe(true);
  });

  it('server /api/flows/validate rejects invalid JSON (400) and Zero-PII literal email/phone', async () => {
    const badRes = await validateFlowPost(
      new Request('http://localhost/api/flows/validate', {
        method: 'POST',
        body: '{invalid json',
      })
    );
    expect(badRes.status).toBe(400);

    const piiGraph = makeValidMinimalGraph();
    piiGraph.nodes[1].config = { message: 'Contact test@example.ru or +7 999 123-45-67' };
    const piiRes = await validateFlowPost(
      new Request('http://localhost/api/flows/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ graph: piiGraph }),
      })
    );
    const piiBody = (await piiRes.json()) as { valid: boolean; issues: Array<{ message: string }> };
    expect(piiBody.valid).toBe(false);
    expect(piiBody.issues.some((i) => i.message.includes('ZERO_PII_VIOLATION'))).toBe(true);
  });
});

describe('FlowBuilderStudio Component Resilience & ErrorBoundary', () => {
  it('ErrorBoundary catches render crash and Reset View restores children', () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    let shouldThrow = true;
    function Crasher() {
      if (shouldThrow) throw new Error('Malformed graph boom');
      return <div data-testid="recovered">Recovered!</div>;
    }
    const onReset = vi.fn(() => {
      shouldThrow = false;
    });

    render(
      <ErrorBoundary title="Canvas recovered" onReset={onReset}>
        <Crasher />
      </ErrorBoundary>
    );
    expect(screen.getByTestId('error-boundary-fallback')).toBeInTheDocument();
    expect(screen.getByText('Malformed graph boom')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Reset View/i }));
    expect(onReset).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('recovered')).toBeInTheDocument();
    consoleSpy.mockRestore();
  });

  it('imports malformed JSON / empty object safely and shows diagnostics on cyclic import', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    await screen.findByTestId('flow-validation-banner');
    fireEvent.click(screen.getByRole('button', { name: /JSON DSL/i }));
    const editor = screen.getByLabelText('Flow JSON editor');

    // Malformed syntax
    fireEvent.change(editor, { target: { value: '{ nodes: [' } });
    fireEvent.click(screen.getByRole('button', { name: /Import & Validate JSON/i }));
    expect(screen.getByRole('alert')).toBeInTheDocument();

    // Empty object
    fireEvent.change(editor, { target: { value: '{}' } });
    fireEvent.click(screen.getByRole('button', { name: /Import & Validate JSON/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/nodes/i);

    // Cyclic graph import
    const cyclic = JSON.stringify({
      schemaVersion: '1.0',
      flowId: 'cyc_ui',
      version: 1,
      name: 'Cycle UI',
      entryNodeId: 't1',
      maxSteps: 10,
      nodes: [
        { id: 't1', type: 'on_form_submit', label: 'T', position: { x: 0, y: 0 }, config: {} },
        { id: 'a', type: 'tarpit', label: 'Loop A', position: { x: 200, y: 0 }, config: {} },
      ],
      edges: [
        { id: 'e1', source: 't1', sourceHandle: 'next', target: 'a' },
        { id: 'e2', source: 'a', sourceHandle: 'next', target: 'a' },
      ],
    });
    fireEvent.change(editor, { target: { value: cyclic } });
    fireEvent.click(screen.getByRole('button', { name: /Import & Validate JSON/i }));

    await waitFor(() => {
      expect(screen.getByTestId('flow-validation-banner')).toHaveTextContent('CYCLE_DETECTED');
    });
    expect(screen.getByTestId('flow-publish-btn')).toBeDisabled();
    expect(screen.getByRole('button', { name: /Run Shadow Mode/i })).toBeDisabled();
  });

  it('BUG: importing nodes with missing position must NOT silently drop them from the React Flow canvas', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    await screen.findByTestId('flow-validation-banner');
    fireEvent.click(screen.getByRole('button', { name: /JSON DSL/i }));
    const editor = screen.getByLabelText('Flow JSON editor');

    const missingPos = JSON.stringify({
      schemaVersion: '1.0',
      flowId: 'miss_pos',
      version: 1,
      name: 'Missing Position',
      entryNodeId: 't_missing',
      maxSteps: 10,
      nodes: [
        { id: 't_missing', type: 'on_form_submit', label: 'Ghost Entry Node' },
        { id: 'a_missing', type: 'allow_and_gate_pixel', label: 'Ghost Allow Node' },
      ],
      edges: [{ id: 'e1', source: 't_missing', sourceHandle: 'next', target: 'a_missing' }],
    });

    fireEvent.change(editor, { target: { value: missingPos } });
    fireEvent.click(screen.getByRole('button', { name: /Import & Validate JSON/i }));

    await waitFor(() => {
      expect(screen.getByText('Ghost Entry Node')).toBeInTheDocument();
      expect(screen.getByText('Ghost Allow Node')).toBeInTheDocument();
    });
  });

  it('SECURITY: FlowBuilderStudio must reject prototype-pollution JSON on import instead of storing it in graph state', async () => {
    const api = createMockAdminApi();
    const saveSpy = vi.spyOn(api, 'saveFlowVersion');
    const session = await api.getSessionContext();

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    await screen.findByTestId('flow-validation-banner');
    fireEvent.click(screen.getByRole('button', { name: /JSON DSL/i }));
    const editor = screen.getByLabelText('Flow JSON editor');

    const polluted = `{
      "schemaVersion": "1.0",
      "flowId": "proto_ui",
      "version": 1,
      "name": "Proto UI",
      "entryNodeId": "t1",
      "maxSteps": 10,
      "nodes": [
        { "id": "t1", "type": "on_form_submit", "label": "Start", "position": { "x": 0, "y": 0 }, "config": { "__proto__": { "polluted": true } } },
        { "id": "a1", "type": "allow_and_gate_pixel", "label": "Allow", "position": { "x": 200, "y": 0 }, "config": {} }
      ],
      "edges": [{ "id": "e1", "source": "t1", "sourceHandle": "next", "target": "a1" }]
    }`;

    fireEvent.change(editor, { target: { value: polluted } });
    fireEvent.click(screen.getByRole('button', { name: /Import & Validate JSON/i }));

    // Should reject cleanly inside modal with role="alert" instead of importing into state
    expect(screen.getByRole('alert')).toHaveTextContent(/proto/i);
    expect(saveSpy).not.toHaveBeenCalled();
  });

  it('supports editing verified_agent_branch, challenge_magic_link, and new velocity_gate dimensions in Node Inspector', async () => {
    const api = createMockAdminApi();
    const session = await api.getSessionContext();

    render(
      <AdminProvider apiClient={api} initialSession={session}>
        <FlowBuilderStudio />
      </AdminProvider>
    );

    await screen.findByLabelText('27-node palette');

    // 1. Add and inspect verified_agent_branch
    fireEvent.click(screen.getByRole('button', { name: /Verified Agent Branch/i }));
    const strictCheckbox = screen.getByTestId('inspector-verified-agent-strict').querySelector('input')!;
    expect(strictCheckbox).toBeChecked();
    fireEvent.click(strictCheckbox);
    expect(strictCheckbox).not.toBeChecked();
    expect((screen.getByLabelText(/Config JSON/i) as HTMLTextAreaElement).value).toContain(
      '"enforceStrictRateLimit": false'
    );

    // 2. Add and inspect challenge_magic_link
    fireEvent.click(screen.getByRole('button', { name: /Magic-Link Confirmation/i }));
    const mlPanel = screen.getByTestId('inspector-magic-link-fields');
    const ttlInput = mlPanel.querySelector('input[type="number"]')!;
    const urlInput = mlPanel.querySelector('input[type="url"]')!;
    fireEvent.change(ttlInput, { target: { value: '300' } });
    fireEvent.change(urlInput, { target: { value: 'https://client.ru/oob' } });
    const mlJson = (screen.getByLabelText(/Config JSON/i) as HTMLTextAreaElement).value;
    expect(mlJson).toContain('"ttlSec": 300');
    expect(mlJson).toContain('"confirmUrlBase": "https://client.ru/oob"');

    // 3. Add and inspect velocity_gate with verified_agent & agent_assisted_session dimensions
    fireEvent.click(screen.getByRole('button', { name: /Velocity Gate/i }));
    const vgPanel = screen.getByTestId('inspector-velocity-gate-fields');
    const dimSelect = vgPanel.querySelector('select')!;
    const optionValues = Array.from(dimSelect.querySelectorAll('option')).map((o) => o.value);
    expect(optionValues).toContain('verified_agent');
    expect(optionValues).toContain('agent_assisted_session');
    fireEvent.change(dimSelect, { target: { value: 'verified_agent' } });
    expect((screen.getByLabelText(/Config JSON/i) as HTMLTextAreaElement).value).toContain(
      '"dimension": "verified_agent"'
    );
    fireEvent.change(dimSelect, { target: { value: 'agent_assisted_session' } });
    expect((screen.getByLabelText(/Config JSON/i) as HTMLTextAreaElement).value).toContain(
      '"dimension": "agent_assisted_session"'
    );
  });
});
