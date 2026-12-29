import {
  ASN_TYPES,
  type CoverageGap,
  type SignalEvaluation,
  type SignalInput,
} from '@frown-detector/shared-types';
import type { LayerEvaluationContext, LayerEvaluationResult } from '../types.js';
import {
  addGapOnce,
  isFiniteNumber,
  parseBrowserFamily,
  parseOsFamily,
  type BrowserFamily,
} from '../utils.js';

/**
 * Coarse approximate coordinates for major RU/CIS/international regions
 * used only when `session.geoDistanceKm` is not pre-computed by ingress.
 */
const REGION_COORDS: Readonly<Record<string, [number, number]>> = {
  'RU-MOW': [55.7558, 37.6173],
  'RU-MOS': [55.7558, 37.6173],
  'RU-SPE': [59.9311, 30.3609],
  'RU-LEN': [59.9311, 30.3609],
  'RU-NVS': [55.0084, 82.9357],
  'RU-SVE': [56.8389, 60.6057],
  'RU-TA': [55.7963, 49.1088],
  'RU-TAT': [55.7963, 49.1088],
  'RU-KDA': [45.0355, 38.9753],
  'RU-NIZ': [56.2965, 43.9361],
  'RU-CHE': [55.1644, 61.4368],
  'RU-SAM': [53.1959, 50.1002],
  'RU-ROS': [47.2357, 39.7015],
  'RU-BA': [54.7388, 55.9721],
  'RU-PER': [58.0105, 56.2502],
  'RU-VOR': [51.6608, 39.2003],
  'RU-VGG': [48.708, 44.5133],
  'RU-KYA': [56.0153, 92.8932],
  'RU-OMS': [54.9885, 73.3242],
  'RU-KGD': [54.7104, 20.4522],
  'RU-VLA': [43.1155, 131.8855],
  'RU-PRI': [43.1155, 131.8855],
  'RU-KHA': [48.4814, 135.0721],
  'RU-IRK': [52.2869, 104.305],
  'KZ-ALA': [43.222, 76.8512],
  'KZ-AST': [51.1694, 71.4491],
  'BY-HM': [53.9045, 27.5615],
  'DE-BE': [52.52, 13.405],
  'DE-BY': [48.1351, 11.582],
  'DE-HE': [50.1109, 8.6821],
  'NL-NH': [52.3676, 4.9041],
  'FR-IDF': [48.8566, 2.3522],
  'GB-LND': [51.5072, -0.1276],
  'PL-MZ': [52.2297, 21.0122],
  'FI-18': [60.1699, 24.9384],
  'SE-AB': [59.3293, 18.0686],
  'TR-34': [41.0082, 28.9784],
  'AE-DU': [25.2048, 55.2708],
  'US-NY': [40.7128, -74.006],
  'US-CA': [34.0522, -118.2437],
  'US-VA': [38.9072, -77.0369],
  'CN-BJ': [39.9042, 116.4074],
  'SG-01': [1.3521, 103.8198],
  'JP-13': [35.6762, 139.6503],
};

const COUNTRY_COORDS: Readonly<Record<string, [number, number]>> = {
  RU: [55.7558, 37.6173],
  KZ: [51.1694, 71.4491],
  BY: [53.9045, 27.5615],
  DE: [52.52, 13.405],
  NL: [52.3676, 4.9041],
  FR: [48.8566, 2.3522],
  GB: [51.5072, -0.1276],
  PL: [52.2297, 21.0122],
  UA: [50.4501, 30.5234],
  FI: [60.1699, 24.9384],
  SE: [59.3293, 18.0686],
  NO: [59.9139, 10.7522],
  EE: [59.437, 24.7536],
  LV: [56.9496, 24.1052],
  LT: [54.6872, 25.2797],
  CH: [47.3769, 8.5417],
  AT: [48.2082, 16.3738],
  IT: [41.9028, 12.4964],
  ES: [40.4168, -3.7038],
  TR: [41.0082, 28.9784],
  GE: [41.7151, 44.8271],
  AM: [40.1792, 44.4991],
  UZ: [41.2995, 69.2401],
  AE: [25.2048, 55.2708],
  US: [38.9072, -77.0369],
  CA: [43.6532, -79.3832],
  BR: [-23.5505, -46.6333],
  CN: [39.9042, 116.4074],
  HK: [22.3193, 114.1694],
  SG: [1.3521, 103.8198],
  JP: [35.6762, 139.6503],
  KR: [37.5665, 126.978],
  IN: [28.6139, 77.209],
};

function lookupRegionCoords(region: string): [number, number] | undefined {
  const upper = region.trim().toUpperCase();
  const exact = REGION_COORDS[upper];
  if (exact) return exact;
  const cc = upper.split('-')[0];
  return cc ? COUNTRY_COORDS[cc] : undefined;
}

/**
 * Expected IANA timezone prefixes/sets for common RU regions and country codes.
 * Intentionally lenient to avoid penalizing travelers/VPNs (soft weight only).
 */
const RU_REGION_TIMEZONES: Readonly<Record<string, readonly string[]>> = {
  'RU-KGD': ['Europe/Kaliningrad'],
  'RU-MOW': ['Europe/Moscow', 'Europe/Kirov', 'Europe/Volgograd', 'Europe/Saratov', 'Europe/Samara'],
  'RU-MOS': ['Europe/Moscow', 'Europe/Kirov', 'Europe/Volgograd', 'Europe/Saratov', 'Europe/Samara'],
  'RU-SPE': ['Europe/Moscow'],
  'RU-LEN': ['Europe/Moscow'],
  'RU-KDA': ['Europe/Moscow'],
  'RU-ROS': ['Europe/Moscow'],
  'RU-TA': ['Europe/Moscow'],
  'RU-TAT': ['Europe/Moscow'],
  'RU-SAM': ['Europe/Samara', 'Europe/Moscow'],
  'RU-SVE': ['Asia/Yekaterinburg'],
  'RU-CHE': ['Asia/Yekaterinburg'],
  'RU-BA': ['Asia/Yekaterinburg'],
  'RU-PER': ['Asia/Yekaterinburg'],
  'RU-OMS': ['Asia/Omsk'],
  'RU-NVS': ['Asia/Novosibirsk', 'Asia/Barnaul', 'Asia/Tomsk', 'Asia/Krasnoyarsk'],
  'RU-KYA': ['Asia/Krasnoyarsk'],
  'RU-IRK': ['Asia/Irkutsk'],
  'RU-KHA': ['Asia/Vladivostok'],
  'RU-VLA': ['Asia/Vladivostok'],
  'RU-PRI': ['Asia/Vladivostok'],
};

const ALL_RU_TIMEZONE_PREFIXES: readonly string[] = [
  'Europe/Kaliningrad',
  'Europe/Moscow',
  'Europe/Kirov',
  'Europe/Simferopol',
  'Europe/Volgograd',
  'Europe/Astrakhan',
  'Europe/Saratov',
  'Europe/Ulyanovsk',
  'Europe/Samara',
  'Asia/Yekaterinburg',
  'Asia/Omsk',
  'Asia/Novosibirsk',
  'Asia/Barnaul',
  'Asia/Tomsk',
  'Asia/Novokuznetsk',
  'Asia/Krasnoyarsk',
  'Asia/Irkutsk',
  'Asia/Chita',
  'Asia/Yakutsk',
  'Asia/Khandyga',
  'Asia/Vladivostok',
  'Asia/Ust-Nera',
  'Asia/Magadan',
  'Asia/Sakhalin',
  'Asia/Srednekolymsk',
  'Asia/Kamchatka',
  'Asia/Anadyr',
  'W-SU',
];

function haversineKm(a: [number, number], b: [number, number]): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(b[0] - a[0]);
  const dLon = toRad(b[1] - a[1]);
  const lat1 = toRad(a[0]);
  const lat2 = toRad(b[0]);
  const h =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 6371 * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(Math.max(0, 1 - h)));
}

function detectJa4Mismatch(ja4: string, uaFamily: BrowserFamily): string | null {
  const lower = ja4.trim().toLowerCase();
  if (!lower || uaFamily === 'unknown' || uaFamily === 'non_browser') return null;

  // Explicit bot/non-browser tags or HTTP/1.1 non-browser TLS signatures
  const prefix = lower.split('_')[0] ?? lower;
  const alpn = prefix.length >= 2 ? prefix.slice(-2) : '';
  const alpnH1 = alpn === 'h1' || alpn === '00';
  const claimsModernBrowser =
    uaFamily === 'chromium' || uaFamily === 'firefox' || uaFamily === 'safari';

  if (
    lower.includes('curl') ||
    lower.includes('python') ||
    lower.includes('golang') ||
    lower.includes('go-http') ||
    lower.includes('openssl') ||
    lower.includes('node')
  ) {
    return 'ja4_non_browser_marker';
  }

  // Known cross-family JA4 markers emitted by ingress bucketing or raw strings
  if (uaFamily === 'chromium' && (lower.includes('firefox') || lower.includes('gecko'))) {
    return 'chromium_ua_firefox_ja4';
  }
  if (uaFamily === 'firefox' && (lower.includes('chromium') || lower.includes('chrome'))) {
    return 'firefox_ua_chromium_ja4';
  }
  if (uaFamily === 'safari' && (lower.includes('chromium') || lower.includes('firefox'))) {
    return 'safari_ua_other_ja4';
  }

  // TLS 1.2 or missing ALPN h2 when claiming modern browser is suspicious
  if (claimsModernBrowser && (prefix.startsWith('t12') && alpnH1)) {
    return 'modern_ua_legacy_tls_h1';
  }
  // Very low cipher suite count (e.g. t13d03xx / t13d05xx) indicates scripting TLS stack
  const cipherCountMatch = /^t1[23][dq]([0-9]{2})/.exec(prefix);
  if (claimsModernBrowser && cipherCountMatch) {
    const ciphers = Number(cipherCountMatch[1]);
    if (Number.isFinite(ciphers) && ciphers >= 0 && ciphers <= 6) {
      return 'modern_ua_minimal_cipher_list';
    }
  }

  return null;
}

function detectH2Ja4hMismatch(
  h2: string | undefined,
  ja4h: string | undefined,
  uaFamily: BrowserFamily
): string | null {
  if (uaFamily !== 'chromium' && uaFamily !== 'firefox' && uaFamily !== 'safari') {
    return null;
  }
  const h2Lower = (h2 ?? '').trim().toLowerCase();
  const ja4hLower = (ja4h ?? '').trim().toLowerCase();

  if (
    ja4hLower.includes('curl') ||
    ja4hLower.includes('python') ||
    /\b(go|golang|go\d)\b/.test(ja4hLower) ||
    ja4hLower.includes('non_browser') ||
    h2Lower.includes('curl') ||
    h2Lower.includes('non_browser')
  ) {
    return 'h2_non_browser_stack';
  }

  // JA4H HTTP/1.1 (`ge11`, `po11`) or zero headers when claiming modern browser
  if (/^(ge|po|he|pu)11/.test(ja4hLower)) {
    return 'h2_downgraded_http11';
  }

  // Pseudo-header order leak (common curl-impersonate / Go net/http2 signature)
  // Modern Chromium uses m,a,s,p; Go net/http2 typically uses m,a,s,p with small window or m,p,s,a
  if (
    h2Lower.includes('m,p,s,a') ||
    h2Lower.includes('m,s,a,p') ||
    h2Lower.includes('m,p,a,s')
  ) {
    if (uaFamily === 'chromium') {
      return 'chromium_pseudo_header_mismatch';
    }
  }
  if (h2Lower.includes('m,a,s,p') && uaFamily === 'firefox') {
    return 'firefox_pseudo_header_mismatch';
  }

  return null;
}

function isTimezoneMismatched(
  geoCc: string | undefined,
  geoRegion: string | undefined,
  timezone: string | undefined
): boolean {
  if (!timezone || !geoCc) return false;
  const tz = timezone.trim();
  const cc = geoCc.trim().toUpperCase();
  const region = geoRegion?.trim().toUpperCase();

  if (cc === 'RU') {
    if (region && RU_REGION_TIMEZONES[region]) {
      const allowed = RU_REGION_TIMEZONES[region];
      // Allow any Russian timezone when region is ambiguous only if foreign check is needed;
      // flag foreign tz immediately, and clearly distant RU tz only as soft mismatch.
      if (!ALL_RU_TIMEZONE_PREFIXES.includes(tz)) return true;
      return !allowed.includes(tz);
    }
    return !ALL_RU_TIMEZONE_PREFIXES.includes(tz);
  }

  // Foreign IP claiming a Russian timezone
  if (ALL_RU_TIMEZONE_PREFIXES.includes(tz) && !['RU', 'BY'].includes(cc)) {
    return true;
  }

  return false;
}

/**
 * Layer 1 — Network & Transport Forensics (Go TLS ingress headers vs UA/session).
 */
export function evaluateLayer1Network(
  input: SignalInput,
  ctx: LayerEvaluationContext
): LayerEvaluationResult {
  const signals: SignalEvaluation[] = [];
  const coverageGaps: CoverageGap[] = [];
  const edge = input.edge;
  const uaFamily = parseBrowserFamily(input.userAgent);
  const osFamily = parseOsFamily(input.userAgent);

  if (!edge || !edge.ja4) {
    addGapOnce(coverageGaps, 'ingress_ja4_missing');
  }

  // 1. NET_MOBILE_CGNAT_FLAG (protective context signal, weight 0)
  if (ctx.isMobileCgnat) {
    signals.push({
      signalId: 'NET_MOBILE_CGNAT_FLAG',
      layer: 1,
      triggered: true,
      scoreDelta: 0,
      evidence: { asnType: 'mobile_cgnat' },
    });
  } else {
    signals.push({
      signalId: 'NET_MOBILE_CGNAT_FLAG',
      layer: 1,
      triggered: false,
      scoreDelta: 0,
    });
  }

  // 2. NET_JA4_UA_MISMATCH
  const ja4Reason = edge?.ja4 ? detectJa4Mismatch(edge.ja4, uaFamily) : null;
  signals.push({
    signalId: 'NET_JA4_UA_MISMATCH',
    layer: 1,
    triggered: ja4Reason !== null,
    scoreDelta: ja4Reason !== null ? ctx.weights.NET_JA4_UA_MISMATCH : 0,
    evidence:
      ja4Reason !== null ? { reason: ja4Reason, uaFamily } : undefined,
  });

  // 3. NET_H2_JA4H_MISMATCH
  const h2Reason =
    edge?.h2 || edge?.ja4h
      ? detectH2Ja4hMismatch(edge.h2, edge.ja4h, uaFamily)
      : null;
  signals.push({
    signalId: 'NET_H2_JA4H_MISMATCH',
    layer: 1,
    triggered: h2Reason !== null,
    scoreDelta: h2Reason !== null ? ctx.weights.NET_H2_JA4H_MISMATCH : 0,
    evidence:
      h2Reason !== null ? { reason: h2Reason, uaFamily } : undefined,
  });

  // 4. NET_TCP_TTL_OS_MISMATCH
  let ttlMismatch = false;
  if (edge && isFiniteNumber(edge.tcpTtl) && edge.tcpTtl > 0) {
    const ttl = edge.tcpTtl;
    // Windows expects ~100..128; Unix/Linux/macOS/Android/iOS expect ~40..64 (lenient for hops)
    if (osFamily === 'windows' && ttl >= 40 && ttl <= 64) {
      ttlMismatch = true;
    } else if (
      (osFamily === 'linux' || osFamily === 'android' || osFamily === 'macos' || osFamily === 'ios') &&
      ttl >= 100 &&
      ttl <= 128
    ) {
      ttlMismatch = true;
    }
  }
  signals.push({
    signalId: 'NET_TCP_TTL_OS_MISMATCH',
    layer: 1,
    triggered: ttlMismatch,
    scoreDelta: ttlMismatch ? ctx.weights.NET_TCP_TTL_OS_MISMATCH : 0,
    evidence:
      ttlMismatch && isFiniteNumber(edge?.tcpTtl)
        ? { tcpTtl: edge.tcpTtl, osFamily }
        : undefined,
  });

  // 5. NET_ASN_DATACENTER (skip penalty for cryptographically verified Layer 0 agents)
  const isDatacenter = edge?.asnType === ASN_TYPES.DATACENTER;
  const isVerifiedAgent = input.verifiedAgent?.verified === true;
  const penalizeDatacenter = isDatacenter && !isVerifiedAgent;
  signals.push({
    signalId: 'NET_ASN_DATACENTER',
    layer: 1,
    triggered: penalizeDatacenter,
    scoreDelta: penalizeDatacenter ? ctx.weights.NET_ASN_DATACENTER : 0,
    evidence: isDatacenter
      ? {
          asnType: ASN_TYPES.DATACENTER,
          ...(isFiniteNumber(edge?.asn) ? { asn: edge.asn } : {}),
          ...(isVerifiedAgent
            ? { verifiedAgent: true, skippedForVerifiedAgent: true }
            : {}),
        }
      : undefined,
  });

  // 6. NET_RTT_PROXY_DELTA (split-TCP proxy relay; higher threshold on mobile_cgnat)
  let rttTriggered = false;
  let rttRatio = 0;
  let rttDeltaUs = 0;
  if (
    edge &&
    isFiniteNumber(edge.tcpRttUs) &&
    isFiniteNumber(edge.tlsRttUs) &&
    edge.tcpRttUs > 0 &&
    edge.tlsRttUs > edge.tcpRttUs
  ) {
    rttDeltaUs = edge.tlsRttUs - edge.tcpRttUs;
    rttRatio = edge.tlsRttUs / Math.max(edge.tcpRttUs, 1);
    const ratioThreshold = ctx.isMobileCgnat
      ? ctx.thresholds.rttProxyRatioCgnat
      : ctx.thresholds.rttProxyRatioDefault;
    if (
      rttDeltaUs >= ctx.thresholds.rttProxyMinDeltaUs &&
      rttRatio >= ratioThreshold
    ) {
      rttTriggered = true;
    }
  }
  signals.push({
    signalId: 'NET_RTT_PROXY_DELTA',
    layer: 1,
    triggered: rttTriggered,
    scoreDelta: rttTriggered ? ctx.weights.NET_RTT_PROXY_DELTA : 0,
    evidence: rttTriggered
      ? {
          rttDeltaUs: Math.round(rttDeltaUs),
          rttRatio: Number(rttRatio.toFixed(2)),
          cgnatThreshold: ctx.isMobileCgnat,
        }
      : undefined,
  });

  // 7. NET_GEO_TZ_MISMATCH (soft weight only)
  const tzMismatch = isTimezoneMismatched(
    edge?.geoCc,
    edge?.geoRegion,
    input.browser?.timezone
  );
  signals.push({
    signalId: 'NET_GEO_TZ_MISMATCH',
    layer: 1,
    triggered: tzMismatch,
    scoreDelta: tzMismatch ? ctx.weights.NET_GEO_TZ_MISMATCH : 0,
    evidence: tzMismatch
      ? {
          geoCc: edge?.geoCc ?? '',
          geoRegion: edge?.geoRegion ?? '',
          tzMismatch: true,
        }
      : undefined,
  });

  // 8. NET_MID_SESSION_GEO_JUMP (>500 km in <10 min)
  let geoJump = false;
  let computedKm = 0;
  let elapsedMs = -1;
  const session = input.session;
  if (
    session &&
    isFiniteNumber(session.previousGeoAtMs) &&
    isFiniteNumber(session.currentAtMs) &&
    session.currentAtMs >= session.previousGeoAtMs
  ) {
    elapsedMs = session.currentAtMs - session.previousGeoAtMs;
    if (elapsedMs < ctx.thresholds.geoJumpMaxElapsedMs) {
      if (isFiniteNumber(session.geoDistanceKm) && session.geoDistanceKm > 0) {
        computedKm = session.geoDistanceKm;
        geoJump = computedKm >= ctx.thresholds.geoJumpMinDistanceKm;
      } else if (
        session.previousGeoRegion &&
        edge?.geoRegion &&
        session.previousGeoRegion.toUpperCase() !== edge.geoRegion.toUpperCase()
      ) {
        const prev = lookupRegionCoords(session.previousGeoRegion);
        const curr = lookupRegionCoords(edge.geoRegion);
        if (prev && curr) {
          computedKm = haversineKm(prev, curr);
          geoJump = computedKm >= ctx.thresholds.geoJumpMinDistanceKm;
        }
      }
    }
  }
  signals.push({
    signalId: 'NET_MID_SESSION_GEO_JUMP',
    layer: 1,
    triggered: geoJump,
    scoreDelta: geoJump ? ctx.weights.NET_MID_SESSION_GEO_JUMP : 0,
    evidence: geoJump
      ? {
          distanceKm: Math.round(computedKm),
          elapsedMs: Math.round(elapsedMs),
        }
      : undefined,
  });

  return { signals, coverageGaps };
}
