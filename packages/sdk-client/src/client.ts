import type {
  EventContextPayload,
  FrownClientConfig,
  FrownClientInstance,
  HoneypotHandle,
  MountHoneypotOptions,
  ProtectRouteRule,
} from './types.js';
import { BehavioralCollector } from './behavior.js';
import { mountHoneypot as mountFormHoneypot } from './honeypot.js';
import { createFrownFetch, installNetworkInterceptors } from './interceptor.js';
import {
  invokeYandexMetrikaGoal,
  validatePassToken,
  type RegisteredDecision,
} from './pixel-gate.js';
import { collectMainProbes, diffMainAndWorker } from './probes.js';
import {
  persistClusterId,
  persistDeviceId,
  readAndHealIdentity,
  readIdentitySync,
} from './storage.js';
import { runWorkerProbe } from './worker-probe.js';

const DEFAULT_ENDPOINT = 'https://api.frown-detector.ru';

function readAttribution(): { utm?: EventContextPayload['utm']; yclid?: string } {
  try {
    if (typeof location === 'undefined' || !location.search) return {};
    const params = new URLSearchParams(location.search);
    const source = params.get('utm_source') ?? undefined;
    const medium = params.get('utm_medium') ?? undefined;
    const campaign = params.get('utm_campaign') ?? undefined;
    const yclid = params.get('yclid') ?? undefined;
    const utm = source || medium || campaign ? { source, medium, campaign } : undefined;
    return { utm, yclid };
  } catch {
    return {};
  }
}

interface ChallengeResponse {
  nonce: string;
  difficulty?: number;
  issuedDid?: string;
}

interface CollectResponse {
  sessionToken?: string;
  fd_did?: string;
  fd_cls?: string;
  deviceId?: string;
  clusterId?: string;
}

export function initFrownDetector(config: FrownClientConfig): FrownClientInstance {
  if (!config || typeof config.publicKey !== 'string' || config.publicKey.trim().length === 0) {
    throw new Error('initFrownDetector requires a non-empty publicKey');
  }

  const endpoint = (config.endpoint ?? DEFAULT_ENDPOINT).replace(/\/+$/, '');
  const fetchFn: typeof fetch =
    config.fetchImpl ??
    (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : (async () => {
      throw new Error('fetch unavailable');
    }));

  const syncId = readIdentitySync();
  let deviceId: string | null = syncId.deviceId;
  let clusterId: string | null = syncId.clusterId;
  let sessionToken: string | null = null;
  let pendingCollect: Promise<string> | null = null;
  let destroyed = false;
  const abortController = new AbortController();

  const honeypots: HoneypotHandle[] = [];
  const registeredDecisions = new Map<string, RegisteredDecision>();
  const behavior = new BehavioralCollector();

  const healPromise = readAndHealIdentity().then((healed) => {
    if (!destroyed) {
      if (healed.deviceId && !deviceId) deviceId = healed.deviceId;
      if (healed.clusterId && !clusterId) clusterId = healed.clusterId;
    }
    return healed;
  });

  const isAnyHoneypotTriggered = (): boolean => honeypots.some((hp) => hp.isTriggered());
  const isAnyTrapClicked = (): boolean => honeypots.some((hp) => hp.isTrapClicked());

  const collectSession = async (): Promise<string> => {
    if (destroyed) return '';
    await healPromise;
    if (destroyed) return '';

    let nonce = '';
    let difficulty = 0;

    try {
      const chRes = await fetchFn(
        `${endpoint}/v1/challenge?key=${encodeURIComponent(config.publicKey)}`,
        {
          method: 'GET',
          credentials: 'include',
          signal: abortController.signal,
          headers: {
            Accept: 'application/json',
            'X-FD-Key': config.publicKey,
            ...(deviceId ? { 'X-FD-DID': deviceId } : {}),
          },
        }
      );
      if (destroyed) return '';
      if (chRes.ok) {
        const ch = (await chRes.json()) as ChallengeResponse;
        if (destroyed) return '';
        nonce = ch.nonce || '';
        difficulty = typeof ch.difficulty === 'number' ? ch.difficulty : 0;
        if (ch.issuedDid && !deviceId) {
          deviceId = ch.issuedDid;
          await persistDeviceId(ch.issuedDid);
          if (destroyed) return '';
        }
      }
    } catch {
      // Network error or aborted on destroy — return empty token gracefully
      return sessionToken ?? '';
    }

    const [mainProbe, workerProbe] = await Promise.all([
      collectMainProbes(),
      runWorkerProbe({
        powPrefix: nonce,
        powDifficulty: difficulty,
        timeoutMs: config.powTimeoutMs ?? 4000,
      }),
    ]);
    if (destroyed) return '';

    const diff = diffMainAndWorker(mainProbe, workerProbe);
    const snap = behavior.getSnapshot();

    try {
      const colRes = await fetchFn(`${endpoint}/v1/collect`, {
        method: 'POST',
        credentials: 'include',
        signal: abortController.signal,
        headers: {
          'Content-Type': 'application/json',
          'X-FD-Key': config.publicKey,
          ...(deviceId ? { 'X-FD-DID': deviceId } : {}),
        },
        body: JSON.stringify({
          publicKey: config.publicKey,
          nonce,
          deviceId,
          clusterId,
          pow: {
            solution: workerProbe.powNonce ?? '',
            hash: workerProbe.powHash ?? '',
            iterations: workerProbe.powIterations ?? 0,
            timedOut: Boolean(workerProbe.powTimedOut),
            difficultyBits: difficulty,
          },
          signals: {
            userAgent: mainProbe.userAgent,
            browser: {
              ...mainProbe,
              workerUnavailable: workerProbe.workerUnavailable,
              ...diff,
              iosMotionPermissionGated: snap.iosMotionPermissionGated,
              isTouchOnly: snap.isTouchOnly,
            },
            behavior: snap,
            deception: {
              honeypotFilled: isAnyHoneypotTriggered(),
              hiddenLinkTrapClicked: isAnyTrapClicked(),
            },
          },
        }),
      });
      if (destroyed) return '';
      if (colRes.ok) {
        const data = (await colRes.json()) as CollectResponse;
        if (destroyed) return '';
        const nextDid = data.fd_did ?? data.deviceId;
        const nextCls = data.fd_cls ?? data.clusterId;
        if (nextDid) {
          deviceId = nextDid;
          await persistDeviceId(nextDid);
          if (destroyed) return '';
        }
        if (nextCls) {
          clusterId = nextCls;
          await persistClusterId(nextCls);
          if (destroyed) return '';
        }
        if (data.sessionToken) {
          sessionToken = data.sessionToken;
        }
      }
    } catch {
      // Fail gracefully without crashing host app
    }

    return sessionToken ?? '';
  };

  const getSessionToken = async (): Promise<string> => {
    if (sessionToken) return sessionToken;
    if (!pendingCollect) {
      pendingCollect = collectSession().finally(() => {
        pendingCollect = null;
      });
    }
    return pendingCollect;
  };

  const buildEventContext = (rule: ProtectRouteRule): EventContextPayload => {
    const snap = behavior.getSnapshot();
    const attr = readAttribution();
    return {
      elapsedMs: snap.elapsedMs,
      honeypotTriggered: isAnyHoneypotTriggered(),
      trapClicked: isAnyTrapClicked(),
      utm: attr.utm,
      yclid: attr.yclid,
      triggerType: rule.triggerType ?? 'form_submit',
    };
  };

  const honeypotDisabled = config.disableHoneypot === true || config.honeypot?.enabled === false;
  if (honeypotDisabled && typeof console !== 'undefined' && typeof console.warn === 'function') {
    console.warn(
      '[frown-detector] Honeypot creation is disabled: this removes the naive HTML-spam trap (DEC_HONEYPOT_FILLED). Leaving hardened honeypots on raw DOM forms risks tripping unverified agents unless routed via WebMCP/MCP or a custom Flow Builder policy.'
    );
  }

  // Auto-inject honeypots if requested and not explicitly disabled
  if (
    !honeypotDisabled &&
    config.honeypot?.enabled &&
    config.honeypot.autoInjectForms &&
    typeof document !== 'undefined'
  ) {
    const forms = document.querySelectorAll('form');
    forms.forEach((form) => {
      const hp = mountFormHoneypot(form, {
        hiddenLinkTrap: config.honeypot?.hiddenLinkTrap,
      });
      if (hp && !honeypots.includes(hp)) honeypots.push(hp);
    });
  }

  const interceptorCallbacks = {
    getSessionToken,
    getSessionTokenSync: () => sessionToken,
    getDeviceId: () => deviceId,
    buildEventContext,
  };

  // Dedicated non-mutating Fetch wrapper with pluggable interceptors (never patches globalThis.fetch)
  const frownFetch = createFrownFetch({
    rules: config.protect ?? [],
    callbacks: interceptorCallbacks,
    baseFetch: config.fetchImpl,
    excludeOrigin: endpoint,
    requestInterceptors: config.fetchInterceptors?.request,
    responseInterceptors: config.fetchInterceptors?.response,
    isDestroyed: () => destroyed,
  });

  // Install XHR interceptors (does not modify globalThis.fetch)
  const interceptor = installNetworkInterceptors(
    config.protect ?? [],
    interceptorCallbacks,
    endpoint,
    config.fetchImpl
  );

  // Trigger background collection unless lazyInit
  if (!config.lazyInit) {
    void getSessionToken();
  }

  const fireGatedGoal = (
    goalName: string,
    passToken: string,
    params?: Record<string, unknown>
  ): boolean => {
    if (typeof goalName !== 'string' || goalName.trim().length === 0) {
      config.pixelGate?.onGoalBlocked?.(goalName, 'empty_goal_name');
      return false;
    }

    const validation = validatePassToken(passToken, {
      activeDeviceId: deviceId,
      registeredDecisions,
      requireRegisteredDecision: true,
    });

    if (!validation.valid) {
      config.pixelGate?.onGoalBlocked?.(goalName, validation.reason ?? 'invalid_token');
      return false;
    }

    if (config.pixelGate?.enabled !== false && config.pixelGate?.yandexCounterId) {
      invokeYandexMetrikaGoal(config.pixelGate.yandexCounterId, goalName, params);
    }
    config.pixelGate?.onGoalAllowed?.(goalName, params);
    return true;
  };

  const mountHoneypot = (
    formEl: HTMLFormElement,
    options?: MountHoneypotOptions
  ): HoneypotHandle | null => {
    if (honeypotDisabled) return null;
    const handle = mountFormHoneypot(formEl, {
      hiddenLinkTrap: options?.hiddenLinkTrap ?? config.honeypot?.hiddenLinkTrap,
      onlyOnPaidAttribution: options?.onlyOnPaidAttribution,
      onTriggered: options?.onTriggered,
    });
    if (handle && !honeypots.includes(handle)) honeypots.push(handle);
    return handle;
  };

  const registerDecision: FrownClientInstance['registerDecision'] = (decision) => {
    if (!decision?.decisionId) return;
    registeredDecisions.set(decision.decisionId, {
      decisionId: decision.decisionId,
      deviceId: decision.deviceId,
      allowPixel: decision.allowPixel,
      passToken: decision.passToken,
    });
    if (decision.deviceId && !deviceId) {
      deviceId = decision.deviceId;
      void persistDeviceId(decision.deviceId);
    }
  };

  const destroy = (): void => {
    if (destroyed) return;
    destroyed = true;
    abortController.abort();
    interceptor.destroy();
    behavior.destroy();
    while (honeypots.length > 0) {
      honeypots.pop()?.destroy();
    }
    registeredDecisions.clear();
  };

  return {
    fetch: frownFetch,
    getDeviceId: () => deviceId,
    getClusterId: () => clusterId,
    getSessionToken,
    fireGatedGoal,
    mountHoneypot,
    registerDecision,
    destroy,
  };
}
