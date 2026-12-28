import { createBadRequestResponse, createNotFoundResponse, createSuccessResponse } from '../utils/errors.js';
import {
  VALID_RETURN_CARRIERS,
  sanitizeRouteText,
  upsertReturnRoute,
  verifyServerRouteToken
} from '../utils/returnRoutes.js';

const MAX_ROUTE_REPORT_BYTES = 4096;
const VALID_CARRIER_SET = new Set(VALID_RETURN_CARRIERS);

function createForbiddenResponse(message = 'Forbidden') {
  return new Response(JSON.stringify({ error: message, code: 403 }), {
    status: 403,
    headers: { 'Content-Type': 'application/json' }
  });
}

function createUnauthorizedJson(message = 'Unauthorized') {
  return new Response(JSON.stringify({ error: message, code: 401 }), {
    status: 401,
    headers: { 'Content-Type': 'application/json' }
  });
}

/**
 * 独立最小回程上报接口：POST /api/route/report
 * - 每机使用按 server_id 派生的独立令牌，只能写入自己的三条浙江回程记录。
 * - 支持单条结构或同主机最多 3 条批量结构（{ server_id, routes: [...] }）。
 */
export async function handleRouteReport(request, env, options = {}) {
  const rawText = await request.text();
  if (!rawText || new TextEncoder().encode(rawText).byteLength > MAX_ROUTE_REPORT_BYTES) {
    return createBadRequestResponse('Payload empty or exceeds 4KB limit');
  }

  let body;
  try {
    body = JSON.parse(rawText);
  } catch {
    return createBadRequestResponse('Invalid JSON payload');
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return createBadRequestResponse('Payload must be a JSON object');
  }

  const serverId = sanitizeRouteText(body.server_id, 64);
  if (!serverId) {
    return createBadRequestResponse('Missing server_id');
  }

  const auth = await verifyServerRouteToken(request, env, serverId);
  if (!auth.ok) {
    if (auth.status === 401) return createUnauthorizedJson(auth.error);
    if (auth.status === 403) return createForbiddenResponse(auth.error);
    return createBadRequestResponse(auth.error);
  }

  const serverExists = await env.DB.prepare('SELECT id FROM servers WHERE id = ?').bind(serverId).first();
  if (!serverExists) {
    return createNotFoundResponse('Server not found');
  }

  const items = Array.isArray(body.routes) ? body.routes : [body];
  if (items.length === 0 || items.length > VALID_RETURN_CARRIERS.length) {
    return createBadRequestResponse('Routes count must be between 1 and 3');
  }

  const seenCarriers = new Set();
  for (const item of items) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return createBadRequestResponse('Each route item must be an object');
    }
    if (item.server_id !== undefined && sanitizeRouteText(item.server_id, 64) !== serverId) {
      return createForbiddenResponse('Cross-server route write rejected');
    }
    const carrier = String(item.carrier || '').trim().toLowerCase();
    if (!VALID_CARRIER_SET.has(carrier)) {
      return createBadRequestResponse('Carrier must be one of ct, cu, cm');
    }
    if (seenCarriers.has(carrier)) {
      return createBadRequestResponse('Duplicate carrier in single report');
    }
    seenCarriers.add(carrier);

    const direction = String(item.direction || 'return').trim().toLowerCase();
    if (direction !== 'return') {
      return createBadRequestResponse('Only return direction is accepted');
    }
  }

  const results = {};
  for (const item of items) {
    const carrier = String(item.carrier).trim().toLowerCase();
    const res = await upsertReturnRoute(env.DB, {
      ...item,
      server_id: serverId,
      carrier,
      direction: 'return'
    }, options);
    results[carrier] = res;
  }

  return createSuccessResponse({
    ok: true,
    server_id: serverId,
    results
  });
}
