import { describe, expect, it } from 'vitest';
import {
  buildPowChallengeInput,
  countLeadingZeroBits,
  createDetectionEngine,
  selectAdaptivePowDifficulty,
  solvePow,
  verifyPow,
} from '../src/index.js';

const BASE_CHALLENGE = {
  projectId: 'proj_alpha',
  nonce: 'nonce_123456',
  ja4Hash: 'ja4_aaaa1111',
  uaHash: 'ua_bbbb2222',
  exp: 2_000_000_000,
  difficultyBits: 8,
};

describe('Active Deception Hard Floors', () => {
  it('enforces hard floors >= 85 (honeypot), >= 90 (hidden link), >= 95 (PoW replay) even with zeroed weights', () => {
    const engine = createDetectionEngine({
      weightOverrides: {
        DEC_HONEYPOT_FILLED: 0,
        DEC_HIDDEN_LINK_TRAP: 0,
        POW_TOKEN_REPLAY: 0,
        BRW_CDP_RUNTIME_LEAK: 0,
      },
    });

    const hp = engine.evaluate({
      triggerType: 'form_submit',
      deception: { honeypotFilled: true },
    });
    expect(hp.riskScore).toBeGreaterThanOrEqual(85);

    const hl = engine.evaluate({
      triggerType: 'form_submit',
      deception: { hiddenLinkTrapClicked: true },
    });
    expect(hl.riskScore).toBeGreaterThanOrEqual(90);

    const replay = engine.evaluate({
      triggerType: 'form_submit',
      pow: { required: true, valid: true, replayed: true },
    });
    expect(replay.riskScore).toBeGreaterThanOrEqual(95);
  });

  it('SECURITY: hardFloorOverrides allows tenant to zero out DEC_HONEYPOT_FILLED floor', () => {
    const engine = createDetectionEngine({
      weightOverrides: { DEC_HONEYPOT_FILLED: 0 },
      hardFloorOverrides: { DEC_HONEYPOT_FILLED: 0 },
    });
    const res = engine.evaluate({
      triggerType: 'form_submit',
      deception: { honeypotFilled: true },
    });
    expect(res.riskScore).toBeGreaterThanOrEqual(85);
  });
});

describe('Proof-of-Work Binding, Replay & DoS Fuzzing', () => {
  it('adaptive difficulty maps risk score bands cleanly', () => {
    expect(selectAdaptivePowDifficulty(0)).toBe(14);
    expect(selectAdaptivePowDifficulty(25)).toBe(14);
    expect(selectAdaptivePowDifficulty(30)).toBe(16);
    expect(selectAdaptivePowDifficulty(50)).toBe(20);
    expect(selectAdaptivePowDifficulty(85)).toBe(22);
    expect(selectAdaptivePowDifficulty(Number.NaN)).toBe(14);
    expect(selectAdaptivePowDifficulty(-10)).toBe(14);
    expect(selectAdaptivePowDifficulty(500)).toBe(22);
  });

  it('solves and verifies valid PoW round-trip and rejects cross-JA4/UA/project/nonce/expired reuse', () => {
    const solved = solvePow(BASE_CHALLENGE);
    expect(solved).not.toBeNull();
    const ok = verifyPow({
      ...BASE_CHALLENGE,
      solution: solved!.solution,
      nowSec: BASE_CHALLENGE.exp - 10,
    });
    expect(ok.valid).toBe(true);

    // Exact boundary exp === nowSec
    expect(
      verifyPow({ ...BASE_CHALLENGE, solution: solved!.solution, nowSec: BASE_CHALLENGE.exp })
        .valid
    ).toBe(true);

    // Expired nonce
    expect(
      verifyPow({ ...BASE_CHALLENGE, solution: solved!.solution, nowSec: BASE_CHALLENGE.exp + 1 })
    ).toMatchObject({ valid: false, reason: 'expired' });

    // Cross-JA4 reuse
    expect(
      verifyPow({
        ...BASE_CHALLENGE,
        ja4Hash: 'ja4_different',
        solution: solved!.solution,
        nowSec: BASE_CHALLENGE.exp - 10,
      })
    ).toMatchObject({ valid: false, reason: 'hash_mismatch' });

    // Cross-UA reuse
    expect(
      verifyPow({
        ...BASE_CHALLENGE,
        uaHash: 'ua_different',
        solution: solved!.solution,
        nowSec: BASE_CHALLENGE.exp - 10,
      })
    ).toMatchObject({ valid: false, reason: 'hash_mismatch' });

    // Cross-project reuse
    expect(
      verifyPow({
        ...BASE_CHALLENGE,
        projectId: 'proj_beta',
        solution: solved!.solution,
        nowSec: BASE_CHALLENGE.exp - 10,
      })
    ).toMatchObject({ valid: false, reason: 'hash_mismatch' });

    // Different nonce
    expect(
      verifyPow({
        ...BASE_CHALLENGE,
        nonce: 'nonce_other',
        solution: solved!.solution,
        nowSec: BASE_CHALLENGE.exp - 10,
      })
    ).toMatchObject({ valid: false, reason: 'hash_mismatch' });
  });

  it('rejects negative, NaN, Infinity, and huge (> 32) difficultyBits without DoS', () => {
    for (const bad of [-1, -100, 33, 10_000, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(solvePow({ ...BASE_CHALLENGE, difficultyBits: bad })).toBeNull();
      expect(
        verifyPow({
          ...BASE_CHALLENGE,
          difficultyBits: bad,
          solution: '0',
          nowSec: BASE_CHALLENGE.exp - 10,
        })
      ).toMatchObject({ valid: false, reason: 'invalid_difficulty' });
    }
  });

  it('SECURITY: verifyPow accepts difficultyBits=0 with ANY arbitrary solution string', () => {
    const res = verifyPow({
      ...BASE_CHALLENGE,
      difficultyBits: 0,
      solution: 'totally_unsolved_garbage',
      nowSec: BASE_CHALLENGE.exp - 10,
    });
    expect(res.valid).toBe(false);
  });

  it('SECURITY: buildPowChallengeInput strips "|" allowing cross-project/nonce canonicalization collisions', () => {
    const a = buildPowChallengeInput({
      projectId: 'proj|a',
      nonce: 'b',
      ja4Hash: 'j',
      uaHash: 'u',
      exp: 1000,
    });
    const b = buildPowChallengeInput({
      projectId: 'proja',
      nonce: 'b',
      ja4Hash: 'j',
      uaHash: 'u',
      exp: 1000,
    });
    expect(a).not.toBe(b);
  });

  it('BUG: verifyPow accepts whitespace-only solution at difficulty 0 and rejects fractional downgrade?', () => {
    const res = verifyPow({
      ...BASE_CHALLENGE,
      difficultyBits: 1,
      solution: '   ',
      nowSec: BASE_CHALLENGE.exp - 10,
    });
    // Should reject whitespace-only as missing_solution, not hash_mismatch
    expect(res.reason).toBe('missing_solution');
  });

  it('SECURITY: evaluateLayer4Pow fails OPEN when pow.required=true and valid/tokenMissing are omitted', () => {
    const engine = createDetectionEngine();
    const res = engine.evaluate({
      triggerType: 'form_submit',
      pow: { required: true }, // caller forgot valid/tokenMissing
    });
    const sig = res.signals.find((s) => s.signalId === 'POW_INVALID_OR_MISSING');
    expect(sig?.triggered).toBe(true);
    expect(res.riskScore).toBeGreaterThanOrEqual(60);
  });

  it('BUG: countLeadingZeroBits stops silently on invalid hex returning fake non-zero bit count', () => {
    expect(countLeadingZeroBits('0000zzzz')).toBe(0);
  });
});
