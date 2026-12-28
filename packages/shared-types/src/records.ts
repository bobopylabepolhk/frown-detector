import { z } from 'zod';
import {
  ApiKeyEnvSchema,
  ApiKeyTypeSchema,
  AsnTypeSchema,
  BlueprintCategorySchema,
  FailModeSchema,
  FlowVersionStatusSchema,
  FrownVerdictSchema,
  HumanLabelSchema,
  InboundSourceSchema,
  OverrideActionSchema,
  OverrideTargetTypeSchema,
  StepUpConfigProviderSchema,
  TenantRoleSchema,
  TenantStatusSchema,
  TriggerTypeSchema,
  WebhookDirectionSchema,
} from './signals.js';
import { FlowGraphDocumentSchema } from './flow-dsl.js';

// ---------------------------------------------------------------------------
// PostgreSQL Control-Plane Records (Spec 02 §5.1)
// ---------------------------------------------------------------------------

export const AgencyRecordSchema = z.object({
  id: z.string(),
  name: z.string(),
  brandDomain: z.string().nullable(),
  brandLogoUrl: z.string().nullable(),
  themeJson: z.record(z.unknown()),
  createdAt: z.string(),
});
export type AgencyRecord = z.infer<typeof AgencyRecordSchema>;

export const TenantRecordSchema = z.object({
  id: z.string(),
  agencyId: z.string(),
  name: z.string(),
  slug: z.string(),
  globalThreatOptIn: z.boolean(),
  tenantHmacPepperRef: z.string(),
  status: TenantStatusSchema,
  createdAt: z.string(),
});
export type TenantRecord = z.infer<typeof TenantRecordSchema>;

export const UserRecordSchema = z.object({
  id: z.string(),
  email: z.string().email(),
  passwordHash: z.string(),
  fullName: z.string(),
  isSuperadmin: z.boolean(),
  createdAt: z.string(),
});
export type UserRecord = z.infer<typeof UserRecordSchema>;

export const TenantMembershipRecordSchema = z.object({
  id: z.string(),
  userId: z.string(),
  agencyId: z.string(),
  tenantId: z.string().nullable(),
  role: TenantRoleSchema,
  canEditFlows: z.boolean(),
  createdAt: z.string(),
});
export type TenantMembershipRecord = z.infer<typeof TenantMembershipRecordSchema>;

export const ProjectRecordSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  name: z.string(),
  slug: z.string(),
  allowedOrigins: z.array(z.string()),
  cnameHost: z.string().nullable(),
  failMode: FailModeSchema,
  avgCpaRub: z.number().min(0),
  activeFlowVersionId: z.string().nullable(),
  shadowFlowVersionId: z.string().nullable(),
  createdAt: z.string(),
});
export type ProjectRecord = z.infer<typeof ProjectRecordSchema>;

export const ApiKeyRecordSchema = z.object({
  id: z.string(),
  projectId: z.string(),
  keyType: ApiKeyTypeSchema,
  env: ApiKeyEnvSchema,
  keyPrefix: z.string(),
  keyHash: z.string(),
  label: z.string(),
  lastUsedAt: z.string().nullable(),
  revokedAt: z.string().nullable(),
  createdAt: z.string(),
});
export type ApiKeyRecord = z.infer<typeof ApiKeyRecordSchema>;

export const FlowBlueprintRecordSchema = z.object({
  id: z.string(),
  agencyId: z.string().nullable(),
  name: z.string(),
  category: BlueprintCategorySchema,
  description: z.string(),
  graphJson: FlowGraphDocumentSchema,
  createdAt: z.string(),
});
export type FlowBlueprintRecord = z.infer<typeof FlowBlueprintRecordSchema>;

export const FlowRecordSchema = z.object({
  id: z.string(),
  projectId: z.string(),
  name: z.string(),
  blueprintId: z.string().nullable(),
  createdAt: z.string(),
});
export type FlowRecord = z.infer<typeof FlowRecordSchema>;

export const FlowVersionRecordSchema = z.object({
  id: z.string(),
  flowId: z.string(),
  version: z.number().int().min(1),
  status: FlowVersionStatusSchema,
  graphJson: FlowGraphDocumentSchema,
  compiledHash: z.string(),
  createdBy: z.string().nullable(),
  publishedAt: z.string().nullable(),
  createdAt: z.string(),
});
export type FlowVersionRecord = z.infer<typeof FlowVersionRecordSchema>;

export const DeviceOverrideRecordSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  projectId: z.string().nullable(),
  targetType: OverrideTargetTypeSchema,
  targetValue: z.string(),
  action: OverrideActionSchema,
  reason: z.string().nullable(),
  sourceDecId: z.string().nullable(),
  expiresAt: z.string().nullable(),
  createdBy: z.string().nullable(),
  createdAt: z.string(),
});
export type DeviceOverrideRecord = z.infer<typeof DeviceOverrideRecordSchema>;

export const WebhookEndpointRecordSchema = z.object({
  id: z.string(),
  projectId: z.string(),
  direction: WebhookDirectionSchema,
  name: z.string(),
  targetUrl: z.string().nullable(),
  inboundSource: InboundSourceSchema.nullable(),
  signingSecretRef: z.string(),
  fieldMappingJson: z.record(z.unknown()),
  enabled: z.boolean(),
  createdAt: z.string(),
});
export type WebhookEndpointRecord = z.infer<typeof WebhookEndpointRecordSchema>;

export const StepUpConfigRecordSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  provider: StepUpConfigProviderSchema,
  credentialsRef: z.string(),
  configJson: z.record(z.unknown()),
  enabled: z.boolean(),
  createdAt: z.string(),
});
export type StepUpConfigRecord = z.infer<typeof StepUpConfigRecordSchema>;

// ---------------------------------------------------------------------------
// ClickHouse Zero-PII Telemetry Records (Spec 02 §5.3)
// ---------------------------------------------------------------------------

export const DecisionRecordSchema = z.object({
  ts: z.string(),
  agencyId: z.string(),
  tenantId: z.string(),
  projectId: z.string(),
  decisionId: z.string(),
  deviceId: z.string(),
  clusterId: z.string(),
  triggerType: TriggerTypeSchema,
  flowVersionId: z.string(),
  isShadowEval: z.boolean().default(false),
  verdict: FrownVerdictSchema,
  allowPixel: z.boolean(),
  riskScore: z.number().int().min(0).max(100),
  confidence: z.number().min(0).max(1),
  reasonCodes: z.array(z.string()),
  coverageGaps: z.array(z.string()),
  executedNodeIds: z.array(z.string()),
  asn: z.number().int().min(0).default(0),
  asnType: AsnTypeSchema.default('unknown'),
  geoCc: z.string().default(''),
  geoRegion: z.string().default(''),
  ja4Family: z.string().default(''),
  tcpRttUs: z.number().int().min(0).default(0),
  tlsRttUs: z.number().int().min(0).default(0),
  utmSource: z.string().default(''),
  utmMedium: z.string().default(''),
  utmCampaignHash: z.string().max(16).default(''),
  placementHash: z.string().max(16).default(''),
  phoneHmacShort: z.string().max(16).default(''),
  estSavedRub: z.number().min(0).default(0),
  latencyMs: z.number().int().min(0).default(0),
  humanLabel: HumanLabelSchema.default('unlabeled'),
});
export type DecisionRecord = z.infer<typeof DecisionRecordSchema>;

export const SignalEventRecordSchema = z.object({
  ts: z.string(),
  tenantId: z.string(),
  projectId: z.string(),
  decisionId: z.string(),
  signalId: z.string(),
  triggered: z.boolean(),
  scoreDelta: z.number().int(),
  metaJson: z.string().default('{}'),
});
export type SignalEventRecord = z.infer<typeof SignalEventRecordSchema>;

export const HourlyRoiBucketSchema = z.object({
  tenantId: z.string(),
  projectId: z.string(),
  hour: z.string(),
  verdict: FrownVerdictSchema,
  utmMedium: z.string(),
  events: z.number().int().min(0),
  savedRub: z.number().min(0),
  pixelsAllowed: z.number().int().min(0),
  pixelsBlocked: z.number().int().min(0),
});
export type HourlyRoiBucket = z.infer<typeof HourlyRoiBucketSchema>;
