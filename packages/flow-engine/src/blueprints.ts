import {
  STEPUP_CONFIG_PROVIDERS,
  STEPUP_NODE_TYPE_MAP,
  type BlueprintCategory,
  type FlowGraphDocument,
  type StepUpConfigProvider,
} from '@frown-detector/shared-types';

export interface FlowBlueprintDefinition {
  id:
    | 'tilda-lead-shield'
    | 'nextjs-b2b-form'
    | 'messenger-funnel-guard'
    | 'anti-buksy-quiz'
    | 'geo-agent-safe';
  name: string;
  category: BlueprintCategory;
  description: string;
  requiredProviders: StepUpConfigProvider[];
  graph: FlowGraphDocument;
}

// ---------------------------------------------------------------------------
// Blueprint 1: Tilda / Marquiz Lead Form CPA Shield (RSYA + Search)
// ---------------------------------------------------------------------------

export const TILDA_LEAD_SHIELD_BLUEPRINT: FlowBlueprintDefinition = {
  id: 'tilda-lead-shield',
  name: 'Tilda / Marquiz Lead Form CPA Shield (RSYA vs Search)',
  category: 'tilda_lead',
  description:
    'Zero-code webhook shield for Tilda and Marquiz lead forms. Blocks stripped scripts and honeypot traps, applies stricter thresholds for Yandex Direct RSYA traffic, and quarantines gray-zone leads without firing pixels.',
  requiredProviders: [],
  graph: {
    schemaVersion: '1.0',
    flowId: 'bp_tilda_lead_shield',
    version: 1,
    name: 'Tilda / Marquiz Lead Form CPA Shield',
    entryNodeId: 'trig_webhook',
    maxSteps: 20,
    nodes: [
      {
        id: 'trig_webhook',
        type: 'on_webhook_inbound',
        label: 'Tilda / Marquiz Webhook',
        position: { x: 0, y: 200 },
        config: { source: 'tilda' },
      },
      {
        id: 'ovr_check',
        type: 'device_override_check',
        label: 'Manual Override',
        position: { x: 240, y: 200 },
        config: {},
      },
      {
        id: 'hard_trap',
        type: 'reason_code_match',
        label: 'Script Stripped / Honeypot',
        position: { x: 480, y: 200 },
        config: {
          match: 'any',
          codes: [
            'SCRIPT_STRIPPED_MISSING',
            'DEC_HONEYPOT_FILLED',
            'DEC_HIDDEN_LINK_TRAP',
            'POW_TOKEN_REPLAY',
          ],
        },
      },
      {
        id: 'utm_split',
        type: 'utm_source_branch',
        label: 'RSYA vs Search',
        position: { x: 740, y: 200 },
        config: {
          field: 'utm_medium',
          cases: [{ handle: 'rsya', equals: ['rsya', 'yan'] }],
        },
      },
      {
        id: 'score_rsya',
        type: 'risk_score_branch',
        label: 'RSYA Risk Thresholds',
        position: { x: 1020, y: 80 },
        config: {
          branches: [
            { handle: 'high', minScore: 60 },
            { handle: 'gray', minScore: 30 },
          ],
          lowConfidenceTo: 'gray',
          minConfidence: 0.6,
        },
      },
      {
        id: 'score_search',
        type: 'risk_score_branch',
        label: 'Search Risk Thresholds',
        position: { x: 1020, y: 320 },
        config: {
          branches: [
            { handle: 'high', minScore: 75 },
            { handle: 'gray', minScore: 45 },
          ],
          lowConfidenceTo: 'gray',
          minConfidence: 0.6,
        },
      },
      {
        id: 'act_shadowban',
        type: 'shadowban',
        label: 'Shadowban (Fake OK)',
        position: { x: 1320, y: 20 },
        config: {
          message: 'Спасибо! Ваша заявка принята.',
          countSavedRub: true,
        },
      },
      {
        id: 'act_quarantine',
        type: 'quarantine_crm',
        label: 'CRM Quarantine (No Pixel)',
        position: { x: 1320, y: 200 },
        config: {
          crmStage: 'quarantine',
          countSavedRub: false,
        },
      },
      {
        id: 'act_allow',
        type: 'allow_and_gate_pixel',
        label: 'Allow + Fire Pixel',
        position: { x: 1320, y: 380 },
        config: {
          passTokenTtlSec: 300,
          emitWebhook: true,
        },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig_webhook', sourceHandle: 'next', target: 'ovr_check' },
      { id: 'e2', source: 'ovr_check', sourceHandle: 'allow', target: 'act_allow' },
      { id: 'e3', source: 'ovr_check', sourceHandle: 'block', target: 'act_shadowban' },
      { id: 'e4', source: 'ovr_check', sourceHandle: 'challenge', target: 'act_quarantine' },
      { id: 'e5', source: 'ovr_check', sourceHandle: 'none', target: 'hard_trap' },
      { id: 'e6', source: 'hard_trap', sourceHandle: 'matched', target: 'act_shadowban' },
      { id: 'e7', source: 'hard_trap', sourceHandle: 'unmatched', target: 'utm_split' },
      { id: 'e8', source: 'utm_split', sourceHandle: 'rsya', target: 'score_rsya' },
      { id: 'e9', source: 'utm_split', sourceHandle: 'default', target: 'score_search' },
      { id: 'e10', source: 'score_rsya', sourceHandle: 'high', target: 'act_shadowban' },
      { id: 'e11', source: 'score_rsya', sourceHandle: 'gray', target: 'act_quarantine' },
      { id: 'e12', source: 'score_rsya', sourceHandle: 'else', target: 'act_allow' },
      { id: 'e13', source: 'score_search', sourceHandle: 'high', target: 'act_shadowban' },
      { id: 'e14', source: 'score_search', sourceHandle: 'gray', target: 'act_quarantine' },
      { id: 'e15', source: 'score_search', sourceHandle: 'else', target: 'act_allow' },
    ],
  },
};

// ---------------------------------------------------------------------------
// Blueprint 2: Next.js / Custom Web App High-Ticket B2B Form
// ---------------------------------------------------------------------------

export const NEXTJS_B2B_FORM_BLUEPRINT: FlowBlueprintDefinition = {
  id: 'nextjs-b2b-form',
  name: 'Next.js / Custom Web App High-Ticket B2B Form',
  category: 'b2b_nextjs',
  description:
    'Escalates cross-tenant flagged threats straight to FlashCall OTP, routes high-risk bots through CPU tarpit to shadowban, and steps up mid-risk leads via Yandex SmartCaptcha with FlashCall fallback.',
  requiredProviders: ['smartcaptcha', 'flashcall_zvonok'],
  graph: {
    schemaVersion: '1.0',
    flowId: 'bp_nextjs_b2b_form',
    version: 1,
    name: 'Next.js High-Ticket B2B Form Shield',
    entryNodeId: 'trig_submit',
    maxSteps: 20,
    nodes: [
      {
        id: 'trig_submit',
        type: 'on_form_submit',
        label: 'Next.js Form Submit',
        position: { x: 0, y: 200 },
        config: { formIdPattern: '*', requirePhoneHash: true },
      },
      {
        id: 'gtg_check',
        type: 'global_threat_check',
        label: 'Global Threat Pool',
        position: { x: 240, y: 200 },
        config: { minTenantsPhoneBurst: 3, minClusterFraudScore: 70 },
      },
      {
        id: 'score_b2b',
        type: 'risk_score_branch',
        label: 'B2B Risk Thresholds',
        position: { x: 500, y: 260 },
        config: {
          branches: [
            { handle: 'high', minScore: 75 },
            { handle: 'gray', minScore: 35 },
          ],
          lowConfidenceTo: 'gray',
          minConfidence: 0.65,
        },
      },
      {
        id: 'act_tarpit',
        type: 'tarpit',
        label: 'CPU Tarpit (8s)',
        position: { x: 780, y: 60 },
        config: { delayMs: 8000, powBits: 21 },
      },
      {
        id: 'ch_smartcaptcha',
        type: 'challenge_smartcaptcha',
        label: 'Yandex SmartCaptcha',
        position: { x: 780, y: 240 },
        config: {
          mode: 'invisible_with_fallback',
          ttlSec: 600,
          provider: 'smartcaptcha',
        },
      },
      {
        id: 'ch_flashcall',
        type: 'challenge_flashcall_sms',
        label: 'FlashCall OTP (Zvonok)',
        position: { x: 1060, y: 160 },
        config: {
          provider: 'flashcall_zvonok',
          fallbackSms: true,
          ttlSec: 600,
        },
      },
      {
        id: 'act_shadowban',
        type: 'shadowban',
        label: 'Shadowban (Fake OK)',
        position: { x: 1060, y: 20 },
        config: {
          message: 'Спасибо! Менеджер скоро свяжется с вами.',
          countSavedRub: true,
        },
      },
      {
        id: 'act_quarantine',
        type: 'quarantine_crm',
        label: 'CRM Quarantine (No Pixel)',
        position: { x: 1340, y: 160 },
        config: {
          crmStage: 'quarantine',
          countSavedRub: false,
        },
      },
      {
        id: 'act_allow',
        type: 'allow_and_gate_pixel',
        label: 'Allow + Fire Pixel',
        position: { x: 1340, y: 340 },
        config: {
          passTokenTtlSec: 300,
          emitWebhook: true,
        },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig_submit', sourceHandle: 'next', target: 'gtg_check' },
      { id: 'e2', source: 'gtg_check', sourceHandle: 'flagged', target: 'ch_flashcall' },
      { id: 'e3', source: 'gtg_check', sourceHandle: 'clean', target: 'score_b2b' },
      { id: 'e4', source: 'score_b2b', sourceHandle: 'high', target: 'act_tarpit' },
      { id: 'e5', source: 'score_b2b', sourceHandle: 'gray', target: 'ch_smartcaptcha' },
      { id: 'e6', source: 'score_b2b', sourceHandle: 'else', target: 'act_allow' },
      { id: 'e7', source: 'act_tarpit', sourceHandle: 'next', target: 'act_shadowban' },
      { id: 'e8', source: 'ch_smartcaptcha', sourceHandle: 'pass', target: 'act_allow' },
      { id: 'e9', source: 'ch_smartcaptcha', sourceHandle: 'fail', target: 'ch_flashcall' },
      { id: 'e10', source: 'ch_flashcall', sourceHandle: 'pass', target: 'act_allow' },
      { id: 'e11', source: 'ch_flashcall', sourceHandle: 'fail', target: 'act_quarantine' },
      { id: 'e12', source: 'ch_flashcall', sourceHandle: 'timeout', target: 'act_quarantine' },
    ],
  },
};

// ---------------------------------------------------------------------------
// Blueprint 3: Telegram / WhatsApp Messenger Funnel Guard
// ---------------------------------------------------------------------------

export const MESSENGER_FUNNEL_GUARD_BLUEPRINT: FlowBlueprintDefinition = {
  id: 'messenger-funnel-guard',
  name: 'Telegram / WhatsApp Messenger Funnel Guard',
  category: 'messenger',
  description:
    'Stops Yandex Metrika auto-goal abuse on wa.me, t.me, and tel: CTA clicks. Masks contact links for CDP/trap bots, verifies mid-risk visitors with Micro-UX slider, and escalates high-risk clicks to Telegram deep-link verification.',
  requiredProviders: ['telegram_bot'],
  graph: {
    schemaVersion: '1.0',
    flowId: 'bp_messenger_funnel_guard',
    version: 1,
    name: 'Telegram / WhatsApp Messenger Funnel Guard',
    entryNodeId: 'trig_cta',
    maxSteps: 20,
    nodes: [
      {
        id: 'trig_cta',
        type: 'on_cta_click',
        label: 'CTA Click (wa.me / t.me / tel:)',
        position: { x: 0, y: 200 },
        config: { ctaType: 'whatsapp' },
      },
      {
        id: 'hard_trap',
        type: 'reason_code_match',
        label: 'Hidden Trap / CDP Leak',
        position: { x: 260, y: 200 },
        config: {
          match: 'any',
          codes: [
            'DEC_HIDDEN_LINK_TRAP',
            'BRW_CDP_RUNTIME_LEAK',
            'BRW_WEBDRIVER_ARTIFACTS',
          ],
        },
      },
      {
        id: 'act_mask_dom',
        type: 'mask_or_swap_dom',
        label: 'Mask Contact DOM',
        position: { x: 540, y: 60 },
        config: {
          selectors: ['a[href^="https://wa.me"]', 'a[href^="https://t.me"]', 'a[href^="tel:"]'],
          swapContactBlock: true,
        },
      },
      {
        id: 'score_cta',
        type: 'risk_score_branch',
        label: 'CTA Risk Thresholds',
        position: { x: 540, y: 260 },
        config: {
          branches: [
            { handle: 'high', minScore: 65 },
            { handle: 'gray', minScore: 35 },
          ],
          lowConfidenceTo: 'gray',
          minConfidence: 0.6,
        },
      },
      {
        id: 'ch_telegram',
        type: 'challenge_telegram_deeplink',
        label: 'Telegram Deep-Link Verify',
        position: { x: 840, y: 180 },
        config: {
          provider: 'telegram_bot',
          ttlSec: 600,
        },
      },
      {
        id: 'ch_micro_ux',
        type: 'challenge_micro_ux',
        label: 'Micro-UX Slider',
        position: { x: 840, y: 340 },
        config: {
          variant: 'slider',
          ttlSec: 300,
        },
      },
      {
        id: 'act_tag_metrika',
        type: 'tag_metrika_param',
        label: 'Tag Metrika Visit Param',
        position: { x: 1120, y: 320 },
        config: {
          params: {
            fd_funnel: 'messenger',
            fd_verified: true,
          },
        },
      },
      {
        id: 'act_shadowban',
        type: 'shadowban',
        label: 'Shadowban CTA',
        position: { x: 840, y: 40 },
        config: {
          message: 'Ссылка временно недоступна, попробуйте позже.',
          countSavedRub: true,
        },
      },
      {
        id: 'act_quarantine',
        type: 'quarantine_crm',
        label: 'CRM Quarantine (No Pixel)',
        position: { x: 1120, y: 160 },
        config: {
          crmStage: 'quarantine',
          countSavedRub: false,
        },
      },
      {
        id: 'act_allow',
        type: 'allow_and_gate_pixel',
        label: 'Allow Redirect + Goal',
        position: { x: 1380, y: 320 },
        config: {
          passTokenTtlSec: 300,
          emitWebhook: false,
        },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig_cta', sourceHandle: 'next', target: 'hard_trap' },
      { id: 'e2', source: 'hard_trap', sourceHandle: 'matched', target: 'act_mask_dom' },
      { id: 'e3', source: 'hard_trap', sourceHandle: 'unmatched', target: 'score_cta' },
      { id: 'e4', source: 'act_mask_dom', sourceHandle: 'next', target: 'act_shadowban' },
      { id: 'e5', source: 'score_cta', sourceHandle: 'high', target: 'ch_telegram' },
      { id: 'e6', source: 'score_cta', sourceHandle: 'gray', target: 'ch_micro_ux' },
      { id: 'e7', source: 'score_cta', sourceHandle: 'else', target: 'act_tag_metrika' },
      { id: 'e8', source: 'ch_micro_ux', sourceHandle: 'pass', target: 'act_tag_metrika' },
      { id: 'e9', source: 'ch_micro_ux', sourceHandle: 'fail', target: 'ch_telegram' },
      { id: 'e10', source: 'ch_telegram', sourceHandle: 'pass', target: 'act_tag_metrika' },
      { id: 'e11', source: 'ch_telegram', sourceHandle: 'fail', target: 'act_quarantine' },
      { id: 'e12', source: 'ch_telegram', sourceHandle: 'timeout', target: 'act_quarantine' },
      { id: 'e13', source: 'act_tag_metrika', sourceHandle: 'next', target: 'act_allow' },
    ],
  },
};

// ---------------------------------------------------------------------------
// Blueprint 4: Anti-«Буксы» & «Слитые базы» Quiz Protection
// ---------------------------------------------------------------------------

export const ANTI_BUKSY_QUIZ_BLUEPRINT: FlowBlueprintDefinition = {
  id: 'anti-buksy-quiz',
  name: 'Anti-«Буксы» & «Слитые базы» Quiz Protection',
  category: 'quiz_pii',
  description:
    'Protects high-volume Marquiz/custom quizzes from micro-task workers (TaskPay/UNU) and bots injecting stolen phone numbers from leaked databases. Requires FlashCall OTP ownership proof on cross-tenant phone bursts, fast submits, and suspicious RSYA traffic.',
  requiredProviders: ['smartcaptcha', 'flashcall_zvonok'],
  graph: {
    schemaVersion: '1.0',
    flowId: 'bp_anti_buksy_quiz',
    version: 1,
    name: 'Anti-Buksy & Leaked DB Quiz Shield',
    entryNodeId: 'trig_quiz',
    maxSteps: 20,
    nodes: [
      {
        id: 'trig_quiz',
        type: 'on_quiz_step',
        label: 'Quiz Final Step',
        position: { x: 0, y: 200 },
        config: { stepRange: [3, 10] },
      },
      {
        id: 'vel_phone',
        type: 'velocity_gate',
        label: 'Phone Hash Velocity (24h)',
        position: { x: 240, y: 200 },
        config: { dimension: 'phone_hash', limit: 2, windowSec: 86400 },
      },
      {
        id: 'gtg_phone',
        type: 'global_threat_check',
        label: 'Cross-Tenant Phone Burst',
        position: { x: 500, y: 220 },
        config: { minTenantsPhoneBurst: 2, minClusterFraudScore: 65 },
      },
      {
        id: 'fast_submit',
        type: 'reason_code_match',
        label: 'Fast Submit / Buksy Paste',
        position: { x: 760, y: 260 },
        config: {
          match: 'any',
          codes: ['BEH_FAST_SUBMIT', 'BEH_KEYSTROKE_VELOCITY'],
        },
      },
      {
        id: 'utm_split',
        type: 'utm_source_branch',
        label: 'RSYA vs Other',
        position: { x: 1020, y: 300 },
        config: {
          field: 'utm_medium',
          cases: [{ handle: 'rsya', equals: ['rsya', 'yan'] }],
        },
      },
      {
        id: 'score_rsya',
        type: 'risk_score_branch',
        label: 'RSYA Risk >= 30',
        position: { x: 1260, y: 260 },
        config: {
          branches: [{ handle: 'suspicious', minScore: 30 }],
        },
      },
      {
        id: 'ch_smartcaptcha',
        type: 'challenge_smartcaptcha',
        label: 'Yandex SmartCaptcha',
        position: { x: 1500, y: 340 },
        config: {
          mode: 'invisible_with_fallback',
          ttlSec: 600,
          provider: 'smartcaptcha',
        },
      },
      {
        id: 'ch_flashcall',
        type: 'challenge_flashcall_sms',
        label: 'FlashCall OTP Ownership',
        position: { x: 1500, y: 140 },
        config: {
          provider: 'flashcall_zvonok',
          fallbackSms: true,
          ttlSec: 600,
        },
      },
      {
        id: 'act_quarantine',
        type: 'quarantine_crm',
        label: 'CRM Quarantine (No Pixel)',
        position: { x: 1780, y: 40 },
        config: {
          crmStage: 'quarantine',
          countSavedRub: false,
        },
      },
      {
        id: 'act_shadowban',
        type: 'shadowban',
        label: 'Shadowban (Fake OK)',
        position: { x: 1780, y: 180 },
        config: {
          message: 'Спасибо! Результаты квиза уже отправляются.',
          countSavedRub: true,
        },
      },
      {
        id: 'act_allow',
        type: 'allow_and_gate_pixel',
        label: 'Allow + Fire Pixel',
        position: { x: 1780, y: 340 },
        config: {
          passTokenTtlSec: 300,
          emitWebhook: true,
        },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig_quiz', sourceHandle: 'next', target: 'vel_phone' },
      { id: 'e2', source: 'vel_phone', sourceHandle: 'exceeded', target: 'act_quarantine' },
      { id: 'e3', source: 'vel_phone', sourceHandle: 'ok', target: 'gtg_phone' },
      { id: 'e4', source: 'gtg_phone', sourceHandle: 'flagged', target: 'ch_flashcall' },
      { id: 'e5', source: 'gtg_phone', sourceHandle: 'clean', target: 'fast_submit' },
      { id: 'e6', source: 'fast_submit', sourceHandle: 'matched', target: 'ch_flashcall' },
      { id: 'e7', source: 'fast_submit', sourceHandle: 'unmatched', target: 'utm_split' },
      { id: 'e8', source: 'utm_split', sourceHandle: 'rsya', target: 'score_rsya' },
      { id: 'e9', source: 'utm_split', sourceHandle: 'default', target: 'ch_smartcaptcha' },
      { id: 'e10', source: 'score_rsya', sourceHandle: 'suspicious', target: 'ch_flashcall' },
      { id: 'e11', source: 'score_rsya', sourceHandle: 'else', target: 'ch_smartcaptcha' },
      { id: 'e12', source: 'ch_smartcaptcha', sourceHandle: 'pass', target: 'act_allow' },
      { id: 'e13', source: 'ch_smartcaptcha', sourceHandle: 'fail', target: 'ch_flashcall' },
      { id: 'e14', source: 'ch_flashcall', sourceHandle: 'pass', target: 'act_allow' },
      { id: 'e15', source: 'ch_flashcall', sourceHandle: 'fail', target: 'act_shadowban' },
      { id: 'e16', source: 'ch_flashcall', sourceHandle: 'timeout', target: 'act_quarantine' },
    ],
  },
};

// ---------------------------------------------------------------------------
// Blueprint 5: GEO & Agent-Safe Lead Funnel (Layer 0 Verified Agents & OOB Magic-Link Confirmation)
// ---------------------------------------------------------------------------

export const GEO_AGENT_SAFE_BLUEPRINT: FlowBlueprintDefinition = {
  id: 'geo-agent-safe',
  name: 'GEO & Agent-Safe Lead Funnel',
  category: 'geo_agent_safe',
  description:
    'Protects SEO/GEO-sensitive landing pages and WebMCP/MCP agent-enabled funnels. Allows verified crawlers and ad verifiers without DOM masking or CPA pixel firing, enforces strict velocity limits and OOB magic-link confirmation for delegated user_action_agents, and applies stricter paid-vs-organic scoring for unverified traffic.',
  requiredProviders: [STEPUP_CONFIG_PROVIDERS.MAGIC_LINK],
  graph: {
    schemaVersion: '1.0',
    flowId: 'bp_geo_agent_safe',
    version: 1,
    name: 'GEO & Agent-Safe Lead Funnel',
    entryNodeId: 'trig_submit',
    maxSteps: 20,
    nodes: [
      {
        id: 'trig_submit',
        type: 'on_form_submit',
        label: 'Form / WebMCP / MCP Submit',
        position: { x: 0, y: 260 },
        config: { formIdPattern: '*' },
      },
      {
        id: 'agent_split',
        type: 'verified_agent_branch',
        label: 'Layer 0 Verified Agent Branch',
        position: { x: 260, y: 260 },
        config: { enforceStrictRateLimit: true },
      },
      {
        id: 'vel_agent',
        type: 'velocity_gate',
        label: 'Verified Agent Rate Limit (5/h)',
        position: { x: 560, y: 160 },
        config: { dimension: 'verified_agent', limit: 5, windowSec: 3600 },
      },
      {
        id: 'ch_magic_link',
        type: STEPUP_NODE_TYPE_MAP.MAGIC_LINK,
        label: 'OOB Magic-Link Confirmation',
        position: { x: 860, y: 180 },
        config: { provider: STEPUP_CONFIG_PROVIDERS.MAGIC_LINK, ttlSec: 600 },
      },
      {
        id: 'utm_split',
        type: 'utm_source_branch',
        label: 'Paid (RSYA/CPC) vs Organic',
        position: { x: 560, y: 400 },
        config: {
          field: 'utm_medium',
          cases: [{ handle: 'paid', equals: ['rsya', 'yan', 'cpc', 'ppc'] }],
        },
      },
      {
        id: 'score_paid',
        type: 'risk_score_branch',
        label: 'Paid Traffic Strict Scoring',
        position: { x: 860, y: 340 },
        config: {
          branches: [
            { handle: 'high', minScore: 70 },
            { handle: 'gray', minScore: 40 },
          ],
          lowConfidenceTo: 'gray',
          minConfidence: 0.6,
        },
      },
      {
        id: 'vel_organic_agent',
        type: 'velocity_gate',
        label: 'Agent-Assisted Session Limit (3/h)',
        position: { x: 860, y: 500 },
        config: { dimension: 'agent_assisted_session', limit: 3, windowSec: 3600 },
      },
      {
        id: 'score_organic',
        type: 'risk_score_branch',
        label: 'Organic Risk Thresholds',
        position: { x: 1140, y: 500 },
        config: {
          branches: [
            { handle: 'high', minScore: 80 },
            { handle: 'gray', minScore: 45 },
          ],
          lowConfidenceTo: 'gray',
          minConfidence: 0.6,
        },
      },
      {
        id: 'act_tarpit',
        type: 'tarpit',
        label: 'CPU Tarpit (6s)',
        position: { x: 1140, y: 320 },
        config: { delayMs: 6000, powBits: 20 },
      },
      {
        id: 'act_shadowban',
        type: 'shadowban',
        label: 'Shadowban (Fake OK)',
        position: { x: 1420, y: 340 },
        config: {
          message: 'Спасибо! Ваша заявка принята.',
          countSavedRub: true,
        },
      },
      {
        id: 'act_quarantine_rate',
        type: 'quarantine_crm',
        label: 'Quarantine (Agent Rate Limited)',
        position: { x: 860, y: 40 },
        config: {
          crmStage: 'quarantine_agent_rate_limit',
          countSavedRub: false,
        },
      },
      {
        id: 'act_quarantine',
        type: 'quarantine_crm',
        label: 'CRM Quarantine (No Pixel)',
        position: { x: 1420, y: 180 },
        config: {
          crmStage: 'quarantine',
          countSavedRub: false,
        },
      },
      {
        id: 'act_allow_crawler',
        type: 'allow_and_gate_pixel',
        label: 'Allow Verified Crawler (No Pixel)',
        position: { x: 560, y: 20 },
        config: {
          passTokenTtlSec: 300,
          emitWebhook: false,
        },
      },
      {
        id: 'act_allow_agent',
        type: 'allow_and_gate_pixel',
        label: 'Allow Confirmed Agent (No Pixel)',
        position: { x: 1420, y: 40 },
        config: {
          passTokenTtlSec: 300,
          emitWebhook: true,
        },
      },
      {
        id: 'act_allow_human',
        type: 'allow_and_gate_pixel',
        label: 'Allow Human + Fire Pixel',
        position: { x: 1420, y: 500 },
        config: {
          passTokenTtlSec: 300,
          emitWebhook: true,
        },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig_submit', sourceHandle: 'next', target: 'agent_split' },
      { id: 'e2', source: 'agent_split', sourceHandle: 'geo_crawler', target: 'act_allow_crawler' },
      { id: 'e3', source: 'agent_split', sourceHandle: 'ad_verifier', target: 'act_allow_crawler' },
      { id: 'e4', source: 'agent_split', sourceHandle: 'user_action_agent', target: 'vel_agent' },
      { id: 'e5', source: 'agent_split', sourceHandle: 'unverified', target: 'utm_split' },
      { id: 'e6', source: 'vel_agent', sourceHandle: 'exceeded', target: 'act_quarantine_rate' },
      { id: 'e7', source: 'vel_agent', sourceHandle: 'ok', target: 'ch_magic_link' },
      { id: 'e8', source: 'ch_magic_link', sourceHandle: 'pass', target: 'act_allow_agent' },
      { id: 'e9', source: 'ch_magic_link', sourceHandle: 'fail', target: 'act_quarantine' },
      { id: 'e10', source: 'ch_magic_link', sourceHandle: 'timeout', target: 'act_quarantine' },
      { id: 'e11', source: 'utm_split', sourceHandle: 'paid', target: 'score_paid' },
      { id: 'e12', source: 'utm_split', sourceHandle: 'default', target: 'score_organic' },
      { id: 'e13', source: 'score_paid', sourceHandle: 'high', target: 'act_tarpit' },
      { id: 'e14', source: 'score_paid', sourceHandle: 'gray', target: 'act_quarantine' },
      { id: 'e15', source: 'score_paid', sourceHandle: 'else', target: 'act_allow_human' },
      { id: 'e16', source: 'act_tarpit', sourceHandle: 'next', target: 'act_shadowban' },
      { id: 'e17', source: 'vel_organic_agent', sourceHandle: 'exceeded', target: 'ch_magic_link' },
      { id: 'e18', source: 'vel_organic_agent', sourceHandle: 'ok', target: 'act_allow_human' },
      { id: 'e19', source: 'score_organic', sourceHandle: 'high', target: 'act_shadowban' },
      { id: 'e20', source: 'score_organic', sourceHandle: 'gray', target: 'ch_magic_link' },
      { id: 'e21', source: 'score_organic', sourceHandle: 'else', target: 'vel_organic_agent' },
    ],
  },
};

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.getOwnPropertyNames(value)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
  }
  return value;
}

deepFreeze(TILDA_LEAD_SHIELD_BLUEPRINT);
deepFreeze(NEXTJS_B2B_FORM_BLUEPRINT);
deepFreeze(MESSENGER_FUNNEL_GUARD_BLUEPRINT);
deepFreeze(ANTI_BUKSY_QUIZ_BLUEPRINT);
deepFreeze(GEO_AGENT_SAFE_BLUEPRINT);

export const FLOW_BLUEPRINTS: ReadonlyArray<FlowBlueprintDefinition> = Object.freeze([
  TILDA_LEAD_SHIELD_BLUEPRINT,
  NEXTJS_B2B_FORM_BLUEPRINT,
  MESSENGER_FUNNEL_GUARD_BLUEPRINT,
  ANTI_BUKSY_QUIZ_BLUEPRINT,
  GEO_AGENT_SAFE_BLUEPRINT,
]);

export function getBlueprintById(
  id: FlowBlueprintDefinition['id']
): FlowBlueprintDefinition | undefined {
  return FLOW_BLUEPRINTS.find((bp) => bp.id === id);
}

/**
 * Deep-clones a blueprint graph into an independent FlowGraphDocument.
 * Zero shared object/array references between the source blueprint and clone.
 */
export function cloneBlueprintToFlow(
  blueprint: FlowBlueprintDefinition | FlowGraphDocument,
  meta: { flowId: string; name: string; version?: number }
): FlowGraphDocument {
  const sourceGraph = 'graph' in blueprint ? blueprint.graph : blueprint;
  const cloned = structuredClone(sourceGraph);
  cloned.flowId = meta.flowId;
  cloned.name = meta.name;
  cloned.version = meta.version ?? 1;
  return cloned;
}
