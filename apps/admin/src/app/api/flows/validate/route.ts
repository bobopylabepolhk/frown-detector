import { timingSafeEqual } from 'node:crypto';
import { NextResponse } from 'next/server';
import { validateFlow } from '@frown-detector/flow-engine/validator';
import {
  StepUpConfigProviderSchema,
  type FlowGraphDocument,
  type StepUpConfigProvider,
} from '@frown-detector/shared-types';

export const runtime = 'nodejs';

const MAX_BODY_BYTES = 512 * 1024; // 512 KB hard cap

interface ValidateBody {
  graph?: unknown;
  enabledProviders?: unknown;
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function isAuthorized(request: Request): boolean {
  const requiredToken = process.env.FD_ADMIN_VALIDATE_TOKEN;
  if (requiredToken) {
    const authHeader = request.headers.get('authorization') ?? '';
    if (!authHeader.startsWith('Bearer ')) return false;
    return constantTimeEquals(authHeader.slice('Bearer '.length).trim(), requiredToken);
  }
  if (process.env.NODE_ENV === 'production') {
    const authHeader = request.headers.get('authorization') ?? '';
    const cookieHeader = request.headers.get('cookie') ?? '';
    return authHeader.startsWith('Bearer ') || cookieHeader.includes('fd_session=');
  }
  return true;
}

function invalidResponse(code: string, message: string, status: number) {
  return NextResponse.json(
    {
      valid: false,
      issues: [{ code, message }],
      topologicalOrder: [],
      maxDepth: 0,
    },
    { status }
  );
}

export async function POST(request: Request) {
  if (!isAuthorized(request)) {
    return invalidResponse('UNAUTHORIZED', 'Authentication required.', 401);
  }

  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredSize = Number(contentLengthHeader);
    if (Number.isFinite(declaredSize) && declaredSize > MAX_BODY_BYTES) {
      return invalidResponse(
        'PAYLOAD_TOO_LARGE',
        `Request body exceeds ${MAX_BODY_BYTES} byte limit.`,
        413
      );
    }
  }

  let rawText: string;
  try {
    rawText = await request.text();
  } catch {
    return invalidResponse('INVALID_SCHEMA', 'Unable to read request body.', 400);
  }

  if (Buffer.byteLength(rawText, 'utf8') > MAX_BODY_BYTES) {
    return invalidResponse(
      'PAYLOAD_TOO_LARGE',
      `Request body exceeds ${MAX_BODY_BYTES} byte limit.`,
      413
    );
  }

  let body: ValidateBody;
  try {
    const parsed: unknown = JSON.parse(rawText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return invalidResponse('INVALID_SCHEMA', 'Request body must be a JSON object.', 400);
    }
    body = parsed as ValidateBody;
  } catch {
    return invalidResponse('INVALID_SCHEMA', 'Request body must be valid JSON.', 400);
  }

  let enabledProviders: StepUpConfigProvider[] | undefined;
  if (body.enabledProviders !== undefined) {
    if (!Array.isArray(body.enabledProviders)) {
      return invalidResponse('INVALID_SCHEMA', 'enabledProviders must be an array.', 400);
    }
    const validated: StepUpConfigProvider[] = [];
    for (const item of body.enabledProviders) {
      const check = StepUpConfigProviderSchema.safeParse(item);
      if (!check.success) {
        return invalidResponse(
          'INVALID_SCHEMA',
          `Invalid provider "${String(item)}" in enabledProviders.`,
          400
        );
      }
      validated.push(check.data);
    }
    enabledProviders = validated;
  }

  try {
    const result = validateFlow(body.graph as FlowGraphDocument, { enabledProviders });
    return NextResponse.json(result, { status: 200 });
  } catch (err) {
    return invalidResponse(
      'VALIDATION_ERROR',
      err instanceof Error ? err.message : 'Unexpected validation error.',
      422
    );
  }
}
