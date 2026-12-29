'use client';

import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  initFrownDetector,
  type FrownClientConfig,
  type FrownClientInstance,
  type HoneypotHandle,
  type MountHoneypotOptions,
} from '@frown-detector/sdk-client';

export interface FrownContextValue {
  ready: boolean;
  fetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
  getDeviceId: () => string | null;
  getClusterId: () => string | null;
  getSessionToken: () => Promise<string>;
  fireGatedGoal: (
    goalName: string,
    passToken: string,
    params?: Record<string, unknown>
  ) => boolean;
  mountHoneypot: (
    formEl: HTMLFormElement,
    options?: MountHoneypotOptions
  ) => HoneypotHandle | null;
  registerDecision: FrownClientInstance['registerDecision'];
}

const FrownContext = createContext<FrownContextValue | null>(null);

export interface FrownProviderProps {
  config: FrownClientConfig;
  children: ReactNode;
}

/**
 * Client-side React provider initializing `@frown-detector/sdk-client` for Next.js App Router.
 */
export function FrownProvider({ config, children }: FrownProviderProps) {
  const instanceRef = useRef<FrownClientInstance | null>(null);
  const [ready, setReady] = useState(false);

  const hiddenLinkTrap = config.honeypot?.hiddenLinkTrap;
  const hiddenLinkTrapKey =
    typeof hiddenLinkTrap === 'object' && hiddenLinkTrap !== null
      ? `${hiddenLinkTrap.enabled ?? ''}|${hiddenLinkTrap.onlyOnPaidAttribution ?? ''}|${hiddenLinkTrap.text ?? ''}`
      : String(hiddenLinkTrap ?? '');

  useEffect(() => {
    const inst = initFrownDetector({
      ...config,
      disableHoneypot: config.disableHoneypot,
      honeypot: config.honeypot,
    });
    instanceRef.current = inst;
    setReady(true);
    return () => {
      inst.destroy();
      if (instanceRef.current === inst) {
        instanceRef.current = null;
      }
      setReady(false);
    };
    // Re-init only when identity or honeypot-toggle config changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    config.publicKey,
    config.endpoint,
    config.disableHoneypot,
    config.honeypot?.enabled,
    config.honeypot?.autoInjectForms,
    hiddenLinkTrapKey,
  ]);

  const value = useMemo<FrownContextValue>(
    () => ({
      ready,
      fetch: (input, init) =>
        instanceRef.current
          ? instanceRef.current.fetch(input, init)
          : globalThis.fetch(input, init),
      getDeviceId: () => instanceRef.current?.getDeviceId() ?? null,
      getClusterId: () => instanceRef.current?.getClusterId() ?? null,
      getSessionToken: async () =>
        instanceRef.current ? instanceRef.current.getSessionToken() : '',
      fireGatedGoal: (goalName, passToken, params) =>
        instanceRef.current
          ? instanceRef.current.fireGatedGoal(goalName, passToken, params)
          : false,
      mountHoneypot: (formEl, options) =>
        instanceRef.current ? instanceRef.current.mountHoneypot(formEl, options) : null,
      registerDecision: (decision) => {
        instanceRef.current?.registerDecision(decision);
      },
    }),
    [ready]
  );

  return <FrownContext.Provider value={value}>{children}</FrownContext.Provider>;
}

/**
 * Hook returning the active Frown Detector client instance helpers.
 */
export function useFrownDetector(): FrownContextValue {
  const ctx = useContext(FrownContext);
  if (!ctx) {
    throw new Error('useFrownDetector must be used within a <FrownProvider>');
  }
  return ctx;
}
