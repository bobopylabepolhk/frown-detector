import type { FastifyInstance } from 'fastify';
import {
  VERIFIED_AGENT_CATEGORIES,
  type ControlPlaneStore,
  type DetectionEngine,
  type HotStateStore,
  type OutboundWebhookPayload,
  type SignalInput,
  type TelemetryStore,
  type VerifiedAgentInfo,
  type ZeroPiiHashes,
} from '@frown-detector/shared-types';
import {
  generateDecisionId,
  generateDeviceId,
  hashZeroPii,
  sha256Hex,
  signWebhookPayload,
  verifySessionToken,
} from '@frown-detector/shared-types/crypto';
import { validateClusterId, validateDeviceId } from '@frown-detector/detection-engine';
import type { ExtendedFlowEngine } from '@frown-detector/flow-engine';
import {
  resolveTenantPepper,
  resolveWebhookSecret,
  type CollectorConfig,
} from '../config.js';
import type { AuditLogger } from '../logger.js';
import { safeSecretEqual } from '../rbac.js';
import type { FetchLike } from '../adapters/stepup.js';
import { getEdgeMetadata } from '../edge-auth.js';
import { WebBotAuthVerifier } from '../web-bot-auth.js';
import {
  collectVelocityAndGtg,
  isSafeOutboundWebhookUrl,
  loadActiveFlowBundle,
  lookupOverrideAction,
  recordZeroPiiTelemetry,
  runShadowEvaluationIfConfigured,
} from '../helpers.js';

export interface InboundWebhookDeps {
  config: CollectorConfig;
  controlPlane: ControlPlaneStore;
  hotState: HotStateStore;
  telemetry: TelemetryStore;
  detectionEngine: DetectionEngine;
  flowEngine: ExtendedFlowEngine;
  webBotAuthVerifier?: WebBotAuthVerifier;
  audit: AuditLogger;
  fetchImpl?: FetchLike;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readNestedString(obj: Record<string, unknown>, path: string | undefined): string | undefined {
  if (!path) return undefined;
  const parts = path.split('.');
  let cur: unknown = obj;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return typeof cur === 'string' && cur.trim().length > 0 ? cur.trim() : undefined;
}

function findFirstString(obj: Record<string, unknown>, candidates: string[]): string | undefined {
  for (const c of candidates) {
    const val = readNestedString(obj, c);
    if (val) return val;
  }
  return undefined;
}

function parseFormUrlEncoded(raw: string): Record<string, unknown> {
  const params = new URLSearchParams(raw);
  const out: Record<string, unknown> = {};
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

function hasFilledHoneypot(fields: Record<string, unknown>): boolean {
  for (const [k, v] of Object.entries(fields)) {
    const lower = k.toLowerCase();
    if (lower.startsWith('_fd_hp_') || lower === '_hp_field' || lower === 'honeypot') {
      if (typeof v === 'string' && v.trim().length > 0) return true;
    }
  }
  return false;
}

/**
 * Zero-PII Inbound Webhook Relay (Tilda / Marquiz / Bitrix / Custom) — Spec 05 §4.
 *
 * Strictly enforces Zero-PII Pass-Through (152-FZ):
 * - Raw payload is parsed ONLY in RAM.
 * - Phone/email are immediately HMAC-hashed in RAM; ZERO raw PII written to DB, Redis, CH, or logs.
 * - Missing/stripped `_fd_token` triggers `SCRIPT_STRIPPED_MISSING` (respects `project.failMode`).
 * - Shadowban returns HTTP 200 OK silently with zero CRM forward.
 * - Allow / quarantine_crm dispatches synchronously with Idempotency-Key + X-FD-Timestamp + X-FD-Signature.
 * - Up to 3 fast in-memory retries (200ms, 800ms, 2000ms); returns HTTP 502 if CRM stays unreachable.
 */
export function registerInboundWebhookRoutes(
  app: FastifyInstance,
  deps: InboundWebhookDeps
): void {
  const {
    config,
    controlPlane,
    hotState,
    telemetry,
    detectionEngine,
    flowEngine,
    webBotAuthVerifier,
    audit,
  } = deps;
  const fetchFn = deps.fetchImpl ?? globalThis.fetch;
  const nowFn = deps.now ?? Date.now;
  const sleepFn = deps.sleep ?? defaultSleep;

  // Accept Tilda/Bitrix application/x-www-form-urlencoded inside this plugin scope
  app.addContentTypeParser(
    'application/x-www-form-urlencoded',
    { parseAs: 'string' },
    (_req, body, done) => {
      try {
        done(null, parseFormUrlEncoded(String(body ?? '')));
      } catch (err) {
        done(err as Error, undefined);
      }
    }
  );

  app.post<{ Params: { projectSlug: string; secret: string } }>(
    '/v1/inbound/:projectSlug/:secret',
    async (request, reply) => {
      const startMs = nowFn();
      const { projectSlug, secret } = request.params;

      const project = await controlPlane.getProjectBySlug(projectSlug);
      if (!project) {
        return reply.code(404).send({ error: 'PROJECT_NOT_FOUND' });
      }
      const tenant = await controlPlane.getTenant(project.tenantId);
      if (!tenant || tenant.status !== 'active') {
        return reply.code(403).send({ error: 'TENANT_INACTIVE' });
      }

      const endpoints = await controlPlane.listWebhookEndpoints(project.id);
      const inboundEndpoint = endpoints.find((ep) => {
        if (ep.direction !== 'inbound' || !ep.enabled) return false;
        const resolved = resolveWebhookSecret(config, ep.signingSecretRef);
        return resolved ? safeSecretEqual(resolved, secret) : false;
      });

      if (!inboundEndpoint) {
        return reply.code(401).send({ error: 'INVALID_WEBHOOK_SECRET' });
      }

      // Raw payload lives strictly in RAM for the duration of this handler
      let rawFields: Record<string, unknown> | undefined =
        request.body && typeof request.body === 'object' && !Array.isArray(request.body)
          ? { ...(request.body as Record<string, unknown>) }
          : {};

      const nowMs = nowFn();
      const nowIso = new Date(nowMs).toISOString();
      const tenantPepper = resolveTenantPepper(config, tenant.tenantHmacPepperRef);

      try {
        const mapping = inboundEndpoint.fieldMappingJson as Record<string, string | undefined>;
        const rawPhone =
          readNestedString(rawFields, mapping.phone) ??
          findFirstString(rawFields, ['phone', 'Phone', 'tel', 'contacts.phone', 'client.phone']);
        const rawEmail =
          readNestedString(rawFields, mapping.email) ??
          findFirstString(rawFields, ['email', 'Email', 'contacts.email', 'client.email']);
        const formName =
          readNestedString(rawFields, mapping.formName) ??
          findFirstString(rawFields, ['formname', 'form_name', 'formid', 'quiz.name']);

        const utmSource =
          readNestedString(rawFields, mapping.utmSource) ??
          findFirstString(rawFields, ['utm_source', 'extra.utm_source', 'utm.source']);
        const utmMedium =
          readNestedString(rawFields, mapping.utmMedium) ??
          findFirstString(rawFields, ['utm_medium', 'extra.utm_medium', 'utm.medium']);
        const utmCampaign =
          readNestedString(rawFields, mapping.utmCampaign) ??
          findFirstString(rawFields, ['utm_campaign', 'extra.utm_campaign', 'utm.campaign']);
        const yclid =
          readNestedString(rawFields, mapping.yclid) ??
          findFirstString(rawFields, ['_fd_yclid', 'yclid', 'extra.yclid']);
        const placement =
          readNestedString(rawFields, mapping.placement) ??
          findFirstString(rawFields, ['placement', 'source_site', 'extra.placement']);

        const fdToken =
          readNestedString(rawFields, mapping.fdToken) ??
          findFirstString(rawFields, ['_fd_token', 'extra._fd_token', 'fd_token']);
        const rawDid =
          readNestedString(rawFields, mapping.fdDid) ??
          findFirstString(rawFields, ['_fd_did', 'extra._fd_did', 'fd_did']);
        const rawCls =
          readNestedString(rawFields, mapping.fdCls) ??
          findFirstString(rawFields, ['_fd_cls', 'extra._fd_cls', 'fd_cls']);
        const validRawCls = rawCls && validateClusterId(rawCls) ? rawCls : undefined;

        const honeypotFilled = hasFilledHoneypot(rawFields);

        // Immediately HMAC-hash PII in RAM (ZERO raw PII written to DB/Redis/CH/logs!)
        const hashes: ZeroPiiHashes = hashZeroPii({
          phone: rawPhone,
          email: rawEmail,
          utmCampaign,
          placement,
          rawClusterId: validRawCls,
          tenantPepper,
          globalPepper: tenant.globalThreatOptIn ? config.globalPepper : undefined,
        });

        let tokenValid = false;
        let tokenReplayed = false;
        let tokenDid: string | undefined;
        let tokenCls: string | undefined;
        let sessionSnapshot = null;

        if (fdToken) {
          const verified = verifySessionToken(config.sessionTokenSecret, fdToken, nowMs);
          if (verified && verified.projectId === project.id) {
            tokenValid = true;
            tokenDid = verified.deviceId;
            tokenCls = verified.clusterId;
            try {
              const fresh = await hotState.claimTokenReplay(sha256Hex(fdToken), 600);
              if (!fresh) tokenReplayed = true;
              sessionSnapshot = await hotState.getSession(verified.sessionId);
            } catch {
              // Redis outage degrades gracefully
            }
          }
        }

        // Trust cryptographically verified tokenDid/tokenCls ahead of caller-supplied fields
        const deviceId =
          tokenDid && validateDeviceId(tokenDid)
            ? tokenDid
            : rawDid && validateDeviceId(rawDid)
              ? rawDid
              : generateDeviceId();
        const clusterId =
          (tokenCls && validateClusterId(tokenCls) ? tokenCls : undefined) ??
          (sessionSnapshot?.cls && validateClusterId(sessionSnapshot.cls)
            ? sessionSnapshot.cls
            : undefined) ??
          validRawCls ??
          detectionEngine.computeClusterId({}, tenantPepper);

        const edge = getEdgeMetadata(request);
        let verifiedAgent: VerifiedAgentInfo | undefined;
        if (webBotAuthVerifier && WebBotAuthVerifier.hasSignatureHeaders(request.headers)) {
          const expectedOrigins = project.cnameHost
            ? [...project.allowedOrigins, `https://${project.cnameHost}`]
            : project.allowedOrigins;
          const wba = await webBotAuthVerifier.verifyRequest(request.headers, hotState, {
            allowedOrigins: expectedOrigins,
          });
          if (wba.verified && wba.agent) {
            verifiedAgent = wba.agent;
          }
        }
        if (!verifiedAgent) {
          verifiedAgent = edge.verifiedAgent;
        }
        const agentAssisted = Boolean(
          verifiedAgent?.verified &&
            verifiedAgent.category === VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT
        );

        const { redisDown, velocity, velocityCounts, globalThreat } =
          await collectVelocityAndGtg({
            hotState,
            tenant,
            deviceId,
            clusterId,
            hashes,
            nowMs,
            projectId: project.id,
            verifiedAgentName: verifiedAgent?.verified ? verifiedAgent.name : undefined,
            agentAssisted,
          });

        const overrideAction = await lookupOverrideAction(
          controlPlane,
          hotState,
          tenant.id,
          project.id,
          { deviceId, clusterId, ipSubnetHmac: hashes.ipSubnetHmac }
        );

        const scriptStripped = !fdToken;
        const signalInput: SignalInput = {
          triggerType: 'webhook_inbound',
          ...(verifiedAgent ? { verifiedAgent } : {}),
          deception: {
            ...(honeypotFilled ? { honeypotFilled: true } : {}),
          },
          pow: {
            required: Boolean(fdToken),
            ...(scriptStripped
              ? { scriptStripped: true, tokenMissing: true }
              : { valid: tokenValid }),
            ...(tokenReplayed ? { replayed: true } : {}),
          },
          session: {
            redisDown,
            currentAtMs: nowMs,
          },
          velocity,
          globalThreat,
        };

        const rawBreakdown = detectionEngine.evaluate(signalInput);

        // Ensure stripped-token handling respects project.failMode
        let breakdown = rawBreakdown;
        if (scriptStripped && project.failMode === 'fail_open') {
          breakdown = {
            ...rawBreakdown,
            riskScore: Math.min(rawBreakdown.riskScore, 35),
            reasonCodes: rawBreakdown.reasonCodes.filter(
              (code) => code !== 'SCRIPT_STRIPPED_MISSING'
            ),
            coverageGaps: rawBreakdown.coverageGaps.includes('script_blocked')
              ? rawBreakdown.coverageGaps
              : [...rawBreakdown.coverageGaps, 'script_blocked'],
          };
        }

        const decisionId = generateDecisionId(nowMs);
        const activeFlow = await loadActiveFlowBundle(controlPlane, project);

        const flowCtx = {
          decisionId,
          deviceId,
          clusterId,
          flowVersionId: activeFlow.flowVersionId,
          breakdown,
          isShadowEval: false,
          overrideAction,
          globalThreat: {
            clusterFraudScore: globalThreat.clusterFraudScore,
            clusterTenantsCount: globalThreat.clusterTenantsCount,
            phoneCrossTenantCount: globalThreat.phoneCrossTenantCount,
          },
          velocityCounts,
          attribution: {
            utmSource,
            utmMedium,
            utmCampaign,
            yclid,
            placement,
          },
          payloadIntegrity: {
            missingFdToken: scriptStripped,
          },
          payloadHashes: hashes,
          avgCpaRub: project.avgCpaRub,
          ...(verifiedAgent ? { verifiedAgent } : {}),
          ...(agentAssisted ? { agentAssisted: true } : {}),
        };

        const flowResult = flowEngine.evaluate(activeFlow.graph, flowCtx, {
          passTokenSecret: config.passTokenSecret,
          projectId: project.id,
          nowMs,
        });

        // For synchronous server-to-server inbound webhooks, map unresolved challenge -> quarantine_crm
        // (NEVER silently allow unconfirmed verified-agent or agent-assisted challenges even on fail_open projects)
        const effectiveVerdict =
          flowResult.verdict === 'challenge'
            ? project.failMode === 'fail_closed' || verifiedAgent?.verified || agentAssisted
              ? 'quarantine_crm'
              : 'allow'
            : flowResult.verdict;
        const effectiveAllowPixel =
          verifiedAgent?.verified || agentAssisted
            ? false
            : effectiveVerdict === 'allow'
              ? flowResult.allowPixel
              : false;
        const effectiveStage =
          effectiveVerdict === 'quarantine_crm'
            ? flowResult.crmStage ?? 'quarantine'
            : 'new';

        const latencyMs = Math.max(0, nowFn() - startMs);

        await recordZeroPiiTelemetry({
          telemetry,
          tenant,
          project,
          decisionId,
          deviceId,
          clusterId,
          triggerType: 'webhook_inbound',
          flowVersionId: activeFlow.flowVersionId,
          isShadowEval: false,
          result: { ...flowResult, verdict: effectiveVerdict, allowPixel: effectiveAllowPixel },
          breakdown,
          utmSource,
          utmMedium,
          hashes,
          latencyMs,
          nowIso,
        });

        await runShadowEvaluationIfConfigured({
          controlPlane,
          telemetry,
          flowEngine,
          tenant,
          project,
          decisionId,
          deviceId,
          clusterId,
          triggerType: 'webhook_inbound',
          flowCtx,
          breakdown,
          utmSource,
          utmMedium,
          hashes,
          latencyMs,
          nowIso,
        });

        // Shadowban / Tarpit: HTTP 200 OK silently, ZERO CRM forward, ZERO oracle
        if (effectiveVerdict === 'shadowban' || effectiveVerdict === 'tarpit') {
          return reply.code(200).send({
            ok: true,
            message: flowResult.clientDirectives.shadowbanMessage ?? 'Спасибо! Заявка принята.',
          });
        }

        // Allow or Quarantine: Synchronous forward to outbound CRM webhook(s)
        const outboundEndpoints = endpoints.filter(
          (ep) => ep.direction === 'outbound' && ep.enabled && ep.targetUrl
        );

        if (outboundEndpoints.length === 0) {
          return reply.code(200).send({
            ok: true,
            decisionId,
            verdict: effectiveVerdict,
            forwarded: false,
          });
        }

        const payload: OutboundWebhookPayload = {
          event: 'lead.evaluated',
          frown: {
            decision_id: decisionId,
            device_id: deviceId,
            cluster_id: clusterId,
            verdict: effectiveVerdict,
            crm_stage: effectiveStage,
            risk_score: Math.round(breakdown.riskScore),
            confidence: breakdown.confidence,
            reason_codes: breakdown.reasonCodes,
            coverage_gaps: breakdown.coverageGaps,
            allow_pixel: effectiveAllowPixel,
            flow_version: activeFlow.version,
            admin_inspect_url: `${config.adminBaseUrl}/forensics/${decisionId}`,
            ...(agentAssisted ? { agent_assisted: true } : {}),
            ...(verifiedAgent?.verified
              ? {
                  verified_agent_name: verifiedAgent.name,
                  verified_agent_category: verifiedAgent.category,
                }
              : {}),
          },
          lead: {
            ...(formName ? { form_name: formName } : {}),
            fields: rawFields,
            attribution: {
              ...(utmSource ? { utm_source: utmSource } : {}),
              ...(utmMedium ? { utm_medium: utmMedium } : {}),
              ...(utmCampaign ? { utm_campaign: utmCampaign } : {}),
              ...(yclid ? { yclid } : {}),
              ...(placement ? { placement } : {}),
            },
          },
        };

        const rawJsonBody = JSON.stringify(payload);
        const retryDelays = config.outboundRetryDelaysMs;

        for (const outEp of outboundEndpoints) {
          if (!isSafeOutboundWebhookUrl(outEp.targetUrl!)) {
            audit.emit('WEBHOOK_DISPATCH_FAILED', {
              tenantId: tenant.id,
              projectId: project.id,
              decisionId,
              meta: {
                endpointId: outEp.id,
                upstreamStatus: 0,
                errorCode: 'UNSAFE_TARGET_URL',
                attempts: 0,
              },
            });
            return reply.code(400).send({
              ok: false,
              error: 'UNSAFE_WEBHOOK_TARGET_URL',
              decisionId,
              verdict: effectiveVerdict,
            });
          }

          const outSecret = resolveWebhookSecret(config, outEp.signingSecretRef);
          if (!outSecret) {
            audit.emit('WEBHOOK_DISPATCH_FAILED', {
              tenantId: tenant.id,
              projectId: project.id,
              decisionId,
              meta: {
                endpointId: outEp.id,
                upstreamStatus: 0,
                errorCode: 'MISSING_SIGNING_SECRET',
                attempts: 0,
              },
            });
            return reply.code(500).send({
              ok: false,
              error: 'WEBHOOK_SECRET_NOT_CONFIGURED',
              decisionId,
              verdict: effectiveVerdict,
            });
          }
          const tsSec = Math.floor(nowFn() / 1000);
          const signature = signWebhookPayload(outSecret, tsSec, rawJsonBody);

          let delivered = false;
          let lastStatus = 0;
          let lastErrCode = 'UNKNOWN';

          const maxAttempts = 1 + retryDelays.length; // initial + up to 3 retries [200, 800, 2000]ms
          for (let attempt = 0; attempt < maxAttempts; attempt++) {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), config.outboundWebhookTimeoutMs);
            try {
              const res = await fetchFn(outEp.targetUrl!, {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/json',
                  'Idempotency-Key': decisionId,
                  'X-FD-Timestamp': String(tsSec),
                  'X-FD-Signature': signature,
                },
                body: rawJsonBody,
                signal: controller.signal,
              });
              lastStatus = res.status;
              if (res.ok) {
                delivered = true;
                break;
              }
              lastErrCode = `HTTP_${res.status}`;
            } catch (err) {
              lastStatus = 0;
              lastErrCode =
                err instanceof Error && err.name === 'AbortError' ? 'TIMEOUT' : 'NETWORK_ERROR';
            } finally {
              clearTimeout(timer);
            }

            if (attempt < retryDelays.length) {
              await sleepFn(retryDelays[attempt] ?? 200);
            }
          }

          if (!delivered) {
            // Strictly zero-PII failure audit event — NO raw body, phone, email, or name!
            audit.emit('WEBHOOK_DISPATCH_FAILED', {
              tenantId: tenant.id,
              projectId: project.id,
              decisionId,
              meta: {
                endpointId: outEp.id,
                upstreamStatus: lastStatus,
                errorCode: lastErrCode,
                attempts: maxAttempts,
              },
            });
            // Return 502 so Tilda/Marquiz natively retries; ZERO raw PII persisted locally!
            return reply.code(502).send({
              ok: false,
              error: 'UPSTREAM_CRM_UNREACHABLE',
              decisionId,
              verdict: effectiveVerdict,
            });
          }
        }

        return reply.code(200).send({
          ok: true,
          decisionId,
          verdict: effectiveVerdict,
          allowPixel: effectiveAllowPixel,
          forwarded: true,
        });
      } finally {
        // Explicitly release transient raw payload reference from request scope
        rawFields = undefined;
      }
    }
  );
}
