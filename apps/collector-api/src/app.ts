import Fastify, {
  LogController,
  type FastifyBaseLogger,
  type FastifyInstance,
} from 'fastify';
import cors from '@fastify/cors';
import cookie from '@fastify/cookie';
import type {
  ControlPlaneStore,
  DetectionEngine,
  HotStateStore,
  TelemetryStore,
} from '@frown-detector/shared-types';
import { createDetectionEngine } from '@frown-detector/detection-engine';
import { createFlowEngine, type ExtendedFlowEngine } from '@frown-detector/flow-engine';
import type { CollectorConfig } from './config.js';
import {
  createAuditLogger,
  createZeroPiiLoggerOptions,
  wrapZeroPiiLogger,
  type AuditSink,
} from './logger.js';
import {
  createDefaultStepUpAdapters,
  type FetchLike,
  type StepUpAdapterRegistry,
} from './adapters/stepup.js';
import { registerPublicRoutes } from './routes/public.js';
import { registerInboundWebhookRoutes } from './routes/inbound-webhook.js';
import { registerAdminRoutes } from './routes/admin.js';
import { WebBotAuthVerifier } from './web-bot-auth.js';

export interface AppDependencies {
  config: CollectorConfig;
  controlPlane: ControlPlaneStore;
  hotState: HotStateStore;
  telemetry: TelemetryStore;
  detectionEngine?: DetectionEngine;
  flowEngine?: ExtendedFlowEngine;
  stepUpAdapters?: Partial<StepUpAdapterRegistry>;
  webBotAuthVerifier?: WebBotAuthVerifier;
  fetchImpl?: FetchLike;
  onAuditEvent?: AuditSink;
  loggerInstance?: FastifyBaseLogger;
  disableRequestLogging?: boolean;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

/**
 * Factory creating a configured Fastify collector-api instance with full
 * dependency injection for hermetic integration and adversarial testing.
 */
export async function createApp(deps: AppDependencies): Promise<FastifyInstance> {
  const { config, controlPlane, hotState, telemetry } = deps;

  const logController = new LogController({
    disableRequestLogging: deps.disableRequestLogging ?? false,
  });

  const app = deps.loggerInstance
    ? Fastify({
        loggerInstance: wrapZeroPiiLogger(deps.loggerInstance, config.logLevel),
        logController,
        trustProxy: false,
      })
    : Fastify({
        logger: createZeroPiiLoggerOptions(config.logLevel),
        logController,
        trustProxy: false,
      });

  const audit = createAuditLogger(app.log, deps.onAuditEvent);
  const detectionEngine = deps.detectionEngine ?? createDetectionEngine();
  const flowEngine =
    deps.flowEngine ??
    createFlowEngine({
      passTokenSecret: config.passTokenSecret,
    });

  const defaultAdapters = createDefaultStepUpAdapters(
    deps.fetchImpl,
    config.magicLinkTokenSecret
  );
  const stepUpAdapters: StepUpAdapterRegistry = {
    smartcaptcha: deps.stepUpAdapters?.smartcaptcha ?? defaultAdapters.smartcaptcha,
    flashcall: deps.stepUpAdapters?.flashcall ?? defaultAdapters.flashcall,
    telegram: deps.stepUpAdapters?.telegram ?? defaultAdapters.telegram,
    microUx: deps.stepUpAdapters?.microUx ?? defaultAdapters.microUx,
    magicLink: deps.stepUpAdapters?.magicLink ?? defaultAdapters.magicLink,
  };

  const webBotAuthVerifier =
    deps.webBotAuthVerifier ??
    new WebBotAuthVerifier({
      enabled: config.webBotAuthEnabled,
      allowlist: config.webBotAuthAllowlist,
      staticJwks: config.webBotAuthStaticJwks,
      allowLiveJwksFetch: config.webBotAuthAllowLiveJwksFetch,
      fetchImpl: deps.fetchImpl,
      now: deps.now,
    });

  const adminAllowedOrigins = new Set<string>();
  try {
    adminAllowedOrigins.add(new URL(config.adminBaseUrl).origin.toLowerCase());
  } catch {
    // Ignore malformed adminBaseUrl
  }

  await app.register(cors, {
    delegator: (req, callback) => {
      const path = (req.url ?? '').split('?')[0] ?? '';
      if (path.startsWith('/v1/admin')) {
        const reqOrigin =
          typeof req.headers.origin === 'string' ? req.headers.origin.toLowerCase() : '';
        const allowed = Boolean(reqOrigin && adminAllowedOrigins.has(reqOrigin));
        callback(null, {
          origin: allowed ? req.headers.origin : false,
          credentials: allowed,
          allowedHeaders: ['Content-Type', 'Authorization'],
          exposedHeaders: ['X-FD-Decision-Id'],
        });
        return;
      }
      if (
        path === '/v1/challenge' ||
        path === '/v1/collect' ||
        path === '/v1/challenge/resume'
      ) {
        callback(null, {
          origin: true,
          credentials: true,
          allowedHeaders: [
            'Content-Type',
            'Authorization',
            'X-FD-Key',
            'X-FD-Public-Key',
            'X-FD-Token',
            'X-FD-DID',
            'X-FD-Event-Ctx',
            'X-FD-Test-Verdict',
            'X-FD-Test-Score',
            'Signature',
            'Signature-Input',
            'Signature-Agent',
            'X-FD-Orig-Authority',
            'X-FD-Orig-Method',
            'X-FD-Orig-Path',
          ],
          exposedHeaders: ['X-FD-Decision-Id'],
        });
        return;
      }
      callback(null, {
        origin: false,
        credentials: false,
      });
    },
  });

  await app.register(cookie);

  // Global Zero-PII error handler — never echoes request bodies, headers, stack traces, or raw PII
  app.setErrorHandler((error, _request, reply) => {
    const err = error as Error & { statusCode?: number; code?: string };
    const statusCode =
      typeof err.statusCode === 'number' && err.statusCode >= 400 && err.statusCode < 600
        ? err.statusCode
        : 500;
    app.log.error(
      {
        err: {
          name: err.name,
          code: err.code,
          statusCode,
          // Never log raw error messages: unhandled exceptions may carry freeform names/PII or JSON snippets
          message: '[REDACTED]',
        },
      },
      'request_error'
    );
    if (statusCode >= 500) {
      return reply.code(statusCode).send({ error: 'INTERNAL_SERVER_ERROR' });
    }
    return reply.code(statusCode).send({
      error: err.code ?? 'BAD_REQUEST',
    });
  });

  // Public collector / verify / step-up / telegram routes
  await app.register(async (instance) => {
    registerPublicRoutes(instance, {
      config,
      controlPlane,
      hotState,
      telemetry,
      detectionEngine,
      flowEngine,
      stepUpAdapters,
      webBotAuthVerifier,
      audit,
      now: deps.now,
    });
  });

  // Encapsulated Zero-PII inbound webhook relay (includes urlencoded parser)
  await app.register(async (instance) => {
    registerInboundWebhookRoutes(instance, {
      config,
      controlPlane,
      hotState,
      telemetry,
      detectionEngine,
      flowEngine,
      webBotAuthVerifier,
      audit,
      fetchImpl: deps.fetchImpl,
      now: deps.now,
      sleep: deps.sleep,
    });
  });

  // Admin Console API (RBAC + strict tenant isolation)
  await app.register(async (instance) => {
    registerAdminRoutes(instance, {
      config,
      controlPlane,
      hotState,
      telemetry,
      flowEngine,
      audit,
      now: deps.now,
    });
  });

  return app;
}
