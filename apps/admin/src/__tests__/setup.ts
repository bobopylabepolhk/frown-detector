import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach, vi } from 'vitest';

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

// jsdom lacks ResizeObserver, required by @xyflow/react
if (typeof globalThis.ResizeObserver === 'undefined') {
  class MockResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  globalThis.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;
}

// jsdom lacks DOMMatrixReadOnly, sometimes referenced by @xyflow/react
if (typeof globalThis.DOMMatrixReadOnly === 'undefined') {
  class MockDOMMatrixReadOnly {
    m22 = 1;
    m11 = 1;
    m41 = 0;
    m42 = 0;
    constructor(_init?: string | number[]) {}
  }
  globalThis.DOMMatrixReadOnly = MockDOMMatrixReadOnly as unknown as typeof DOMMatrixReadOnly;
}

// Lightweight next/link and next/navigation mocks for App Router client components
vi.mock('next/link', async () => {
  const React = await import('react');
  return {
    default: ({
      href,
      children,
      ...rest
    }: {
      href: string;
      children: React.ReactNode;
      [key: string]: unknown;
    }) => React.createElement('a', { href, ...rest }, children),
  };
});

vi.mock('next/navigation', () => ({
  usePathname: () => '/',
  useRouter: () => ({
    push: vi.fn(),
    replace: vi.fn(),
    prefetch: vi.fn(),
    back: vi.fn(),
  }),
}));

// Default fetch mock fallback? Leave unmocked per test unless overridden so relative /api/flows/validate fails cleanly in jsdom
