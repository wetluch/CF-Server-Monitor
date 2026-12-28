/**
 * 浙江三网 IPv4 回程慢更新存储、单机隔离鉴权与防抖状态机。
 *
 * 设计边界：
 * - 每台主机仅能写自身的三条回程记录（ct / cu / cm），token 由服务端按 server_id 绑定派生，不下发管理员权限。
 * - 仅保存精炼摘要与状态字段，逐跳原始证据留在主机受限本地，不写入远端数据库。
 * - 读取时沿用现有私有访问边界，且在表不存在或查询异常时平滑降级，不影响主监控链路。
 */

export const VALID_RETURN_CARRIERS = Object.freeze(['ct', 'cu', 'cm']);
export const CONFIRM_HITS_REQUIRED = 3;
export const STALE_FAILURE_THRESHOLD = 2;
// 计划排程为北京时间 02 / 08 / 14 / 20 / 22 时，相邻两轮最长间隔 12 小时，留 4 小时宽容余量。
export const DEFAULT_ROUTE_STALE_MS = 16 * 60 * 60 * 1000;

const VALID_CARRIER_SET = new Set(VALID_RETURN_CARRIERS);
const initializedDbs = new WeakSet();
const HMAC_ALGORITHM = { name: 'HMAC', hash: 'SHA-256' };

export const CREATE_RETURN_ROUTES_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS server_return_routes (
    server_id TEXT NOT NULL,
    carrier TEXT NOT NULL,
    direction TEXT NOT NULL DEFAULT 'return',
    short_label TEXT NOT NULL DEFAULT '',
    full_path TEXT NOT NULL DEFAULT '',
    asn_path TEXT NOT NULL DEFAULT '',
    evidence_note TEXT NOT NULL DEFAULT '',
    target_host TEXT NOT NULL DEFAULT '',
    target_ip TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'untested',
    candidate_short_label TEXT NOT NULL DEFAULT '',
    candidate_full_path TEXT NOT NULL DEFAULT '',
    candidate_asn_path TEXT NOT NULL DEFAULT '',
    candidate_hits INTEGER NOT NULL DEFAULT 0,
    last_probe_at INTEGER NOT NULL DEFAULT 0,
    last_confirmed_at INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (server_id, carrier)
  )
`;

function constantTimeEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function toBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function sanitizeRouteText(value, maxLen = 64) {
  if (value === null || value === undefined || value === false) return '';
  const cleaned = String(value)
    .replace(/\s*(?:->|=>)\s*/g, '→')
    .replace(/[\u0000-\u001f\u007f<>]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return '';
  return Array.from(cleaned).slice(0, maxLen).join('').trim();
}

export function normalizeRoutePathKey(fullPath) {
  const text = sanitizeRouteText(fullPath, 96);
  if (!text) return '';
  return text
    .replace(/\s*(?:->|=>|→)\s*/g, '→')
    .replace(/\s+/g, ' ')
    .toUpperCase();
}

export function normalizeShortRouteLabel(shortLabel, fullPath = '') {
  const explicit = sanitizeRouteText(shortLabel, 24);
  if (explicit) return explicit;
  const full = sanitizeRouteText(fullPath, 64);
  if (!full) return '';
  if (/10099\s*(?:->|→)\s*9929/i.test(full)) return '9929';
  return sanitizeRouteText(full, 24);
}

export function normalizeTimestampMs(raw, fallbackMs = Date.now()) {
  if (raw === undefined || raw === null || raw === '') return fallbackMs;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallbackMs;
  return n < 1e12 ? Math.round(n * 1000) : Math.round(n);
}

/**
 * 为单台主机派生专用回程上报令牌（HMAC-SHA256，与后台登录凭证隔离）。
 * 优先使用独立的 ROUTE_REPORT_SECRET；未配置时回退至 API_SECRET + 专用域分离前缀。
 */
export async function deriveServerRouteToken(env, serverId) {
  const id = sanitizeRouteText(serverId, 64);
  const rootSecret = String(env?.ROUTE_REPORT_SECRET || env?.API_SECRET || '').trim();
  if (!id || !rootSecret) return '';

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(rootSecret),
    HMAC_ALGORITHM,
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign(
    HMAC_ALGORITHM,
    key,
    encoder.encode(`cfsm-return-route:v1:${id}`)
  );
  return toBase64Url(new Uint8Array(sig));
}

export function extractRouteReportToken(request) {
  const headerToken = String(request?.headers?.get('X-Route-Token') || '').trim();
  if (headerToken) return headerToken;
  const auth = String(request?.headers?.get('Authorization') || '').trim();
  const parts = auth.split(/\s+/);
  return parts[0] === 'Bearer' && parts[1] ? parts[1].trim() : '';
}

export async function verifyServerRouteToken(request, env, serverId) {
  const provided = extractRouteReportToken(request);
  if (!provided) {
    return { ok: false, status: 401, error: 'Missing route report token' };
  }
  const expected = await deriveServerRouteToken(env, serverId);
  if (!expected) {
    return { ok: false, status: 500, error: 'Route report secret unavailable' };
  }
  if (!constantTimeEquals(provided, expected)) {
    return { ok: false, status: 403, error: 'Route token does not match target server' };
  }
  return { ok: true, status: 200 };
}

export async function ensureReturnRoutesTable(db) {
  if (!db) return;
  if (initializedDbs.has(db)) return;
  await db.prepare(CREATE_RETURN_ROUTES_TABLE_SQL).run();
  initializedDbs.add(db);
}

function emptyRouteRow(serverId, carrier) {
  return {
    server_id: serverId,
    carrier,
    direction: 'return',
    short_label: '',
    full_path: '',
    asn_path: '',
    evidence_note: '',
    target_host: '',
    target_ip: '',
    status: 'untested',
    candidate_short_label: '',
    candidate_full_path: '',
    candidate_asn_path: '',
    candidate_hits: 0,
    last_probe_at: 0,
    last_confirmed_at: 0,
    consecutive_failures: 0
  };
}

/**
 * 纯函数状态机：按单机单运营商计算下一持久化记录。
 */
export function computeNextReturnRouteState(existingRow, report, nowMs = Date.now()) {
  const serverId = sanitizeRouteText(report.server_id, 64);
  const carrier = String(report.carrier || '').trim().toLowerCase();
  if (!serverId) throw new Error('Missing server_id');
  if (!VALID_CARRIER_SET.has(carrier)) throw new Error('Invalid carrier');

  const direction = String(report.direction || 'return').trim().toLowerCase();
  if (direction !== 'return') throw new Error('Only return direction is supported');

  const prev = existingRow ? { ...emptyRouteRow(serverId, carrier), ...existingRow } : emptyRouteRow(serverId, carrier);
  const probeAt = normalizeTimestampMs(report.probe_at, nowMs);

  // 乱序或重放的旧探测结果直接幂等忽略，防止状态倒退。
  if (prev.last_probe_at > 0 && probeAt < prev.last_probe_at) {
    return { action: 'ignored_out_of_order', record: prev };
  }

  const targetHost = sanitizeRouteText(report.target_host, 128) || prev.target_host;
  const targetIp = sanitizeRouteText(report.target_ip, 64) || prev.target_ip;
  const evidenceNote = sanitizeRouteText(report.evidence_note, 160);
  const hasConfirmed = Boolean(prev.full_path && prev.last_confirmed_at > 0);
  const ok = report.ok !== false;
  const targetChanged = report.target_changed === true;

  // 解析终点发生变动且未完成归属复核：暂停切路，保留原确认值。
  if (targetChanged) {
    const next = {
      ...prev,
      target_host: targetHost,
      target_ip: targetIp,
      evidence_note: evidenceNote || prev.evidence_note,
      last_probe_at: probeAt,
      status: hasConfirmed ? 'pending_confirm' : prev.status
    };
    return { action: 'target_changed_hold', record: next };
  }

  // 探测失败：绝不覆盖上次确认值，绝不刷新 last_confirmed_at。
  if (!ok) {
    const failures = Number(prev.consecutive_failures || 0) + 1;
    const nextStatus = hasConfirmed
      ? (failures >= STALE_FAILURE_THRESHOLD ? 'stale' : prev.status)
      : 'untested';
    const next = {
      ...prev,
      target_host: targetHost,
      target_ip: targetIp,
      evidence_note: evidenceNote || prev.evidence_note,
      last_probe_at: probeAt,
      consecutive_failures: failures,
      status: nextStatus
    };
    return { action: 'failed_preserved', record: next };
  }

  const fullPath = sanitizeRouteText(report.full_path, 64);
  const shortLabel = normalizeShortRouteLabel(report.short_label, fullPath);
  const asnPath = sanitizeRouteText(report.asn_path, 128);
  const unidentified = report.unidentified === true || !fullPath || !shortLabel;

  // 有响应但缺少可靠跨境骨干证据：不猜测产品等级。
  if (unidentified) {
    if (!hasConfirmed) {
      return {
        action: 'unidentified',
        record: {
          ...prev,
          short_label: '',
          full_path: '',
          asn_path: asnPath,
          evidence_note: evidenceNote || prev.evidence_note,
          target_host: targetHost,
          target_ip: targetIp,
          status: 'unknown',
          candidate_short_label: '',
          candidate_full_path: '',
          candidate_asn_path: '',
          candidate_hits: 0,
          last_probe_at: probeAt,
          consecutive_failures: 0
        }
      };
    }

    const failures = Number(prev.consecutive_failures || 0) + 1;
    return {
      action: 'unidentified_preserved',
      record: {
        ...prev,
        evidence_note: evidenceNote || prev.evidence_note,
        target_host: targetHost,
        target_ip: targetIp,
        last_probe_at: probeAt,
        consecutive_failures: failures,
        status: failures >= STALE_FAILURE_THRESHOLD ? 'stale' : 'pending_confirm'
      }
    };
  }

  // 初测获得有效证据：直接确认。
  if (!hasConfirmed) {
    return {
      action: 'confirmed_initial',
      record: {
        ...prev,
        short_label: shortLabel,
        full_path: fullPath,
        asn_path: asnPath,
        evidence_note: evidenceNote,
        target_host: targetHost,
        target_ip: targetIp,
        status: 'confirmed',
        candidate_short_label: '',
        candidate_full_path: '',
        candidate_asn_path: '',
        candidate_hits: 0,
        last_probe_at: probeAt,
        last_confirmed_at: probeAt,
        consecutive_failures: 0
      }
    };
  }

  const confirmedKey = normalizeRoutePathKey(prev.full_path);
  const incomingKey = normalizeRoutePathKey(fullPath);

  // 与当前已确认路径一致：刷新确认时间、清空候选中状态并退出过期态。
  if (incomingKey === confirmedKey) {
    return {
      action: 'confirmed_refreshed',
      record: {
        ...prev,
        short_label: shortLabel,
        full_path: fullPath,
        asn_path: asnPath || prev.asn_path,
        evidence_note: evidenceNote || prev.evidence_note,
        target_host: targetHost,
        target_ip: targetIp,
        status: 'confirmed',
        candidate_short_label: '',
        candidate_full_path: '',
        candidate_asn_path: '',
        candidate_hits: 0,
        last_probe_at: probeAt,
        last_confirmed_at: probeAt,
        consecutive_failures: 0
      }
    };
  }

  // 新路径与已确认路径不同：进入三次一致确认逻辑。
  const candidateKey = normalizeRoutePathKey(prev.candidate_full_path);
  const sameCandidate = candidateKey && candidateKey === incomingKey;
  const nextHits = sameCandidate ? Number(prev.candidate_hits || 0) + 1 : 1;

  if (nextHits >= CONFIRM_HITS_REQUIRED) {
    return {
      action: 'replaced_confirmed',
      record: {
        ...prev,
        short_label: shortLabel,
        full_path: fullPath,
        asn_path: asnPath,
        evidence_note: evidenceNote,
        target_host: targetHost,
        target_ip: targetIp,
        status: 'confirmed',
        candidate_short_label: '',
        candidate_full_path: '',
        candidate_asn_path: '',
        candidate_hits: 0,
        last_probe_at: probeAt,
        last_confirmed_at: probeAt,
        consecutive_failures: 0
      }
    };
  }

  return {
    action: sameCandidate ? 'pending_confirm_progress' : 'pending_confirm_started',
    record: {
      ...prev,
      target_host: targetHost,
      target_ip: targetIp,
      evidence_note: evidenceNote || prev.evidence_note,
      status: 'pending_confirm',
      candidate_short_label: shortLabel,
      candidate_full_path: fullPath,
      candidate_asn_path: asnPath,
      candidate_hits: nextHits,
      last_probe_at: probeAt,
      consecutive_failures: 0
    }
  };
}

/**
 * 面向只读 API 输出的精炼摘要，叠加时间维度的过期降级评估。
 */
export function formatReturnRouteSummary(row, nowMs = Date.now(), staleThresholdMs = DEFAULT_ROUTE_STALE_MS) {
  if (!row) return null;
  const lastConfirmedAt = Number(row.last_confirmed_at || 0);
  const lastProbeAt = Number(row.last_probe_at || 0);
  const consecutiveFailures = Number(row.consecutive_failures || 0);
  const hasConfirmed = Boolean(row.full_path && lastConfirmedAt > 0);

  const expiredByAge = hasConfirmed && staleThresholdMs > 0 && (nowMs - lastConfirmedAt) > staleThresholdMs;
  const expiredByFailures = hasConfirmed && consecutiveFailures >= STALE_FAILURE_THRESHOLD;
  const stale = row.status === 'stale' || expiredByAge || expiredByFailures;

  let status = row.status || (hasConfirmed ? 'confirmed' : 'untested');
  if (stale && hasConfirmed) {
    status = 'stale';
  }

  return {
    carrier: row.carrier,
    direction: row.direction || 'return',
    short_label: row.short_label || '',
    full_path: row.full_path || '',
    asn_path: row.asn_path || '',
    status,
    stale,
    ...(row.candidate_short_label ? {
      candidate_short_label: row.candidate_short_label,
      candidate_full_path: row.candidate_full_path || row.candidate_short_label,
      candidate_hits: Number(row.candidate_hits || 0)
    } : {}),
    target_host: row.target_host || '',
    last_probe_at: lastProbeAt,
    last_confirmed_at: lastConfirmedAt,
    consecutive_failures: consecutiveFailures
  };
}

export async function upsertReturnRoute(db, report, options = {}) {
  const nowMs = options.now ?? Date.now();
  const staleThresholdMs = options.staleThresholdMs ?? DEFAULT_ROUTE_STALE_MS;
  await ensureReturnRoutesTable(db);

  const serverId = sanitizeRouteText(report.server_id, 64);
  const carrier = String(report.carrier || '').trim().toLowerCase();
  const existing = await db.prepare(
    'SELECT * FROM server_return_routes WHERE server_id = ? AND carrier = ?'
  ).bind(serverId, carrier).first();

  const { action, record } = computeNextReturnRouteState(existing, {
    ...report,
    server_id: serverId,
    carrier
  }, nowMs);

  if (action !== 'ignored_out_of_order') {
    await db.prepare(`
      INSERT INTO server_return_routes (
        server_id, carrier, direction,
        short_label, full_path, asn_path, evidence_note,
        target_host, target_ip, status,
        candidate_short_label, candidate_full_path, candidate_asn_path, candidate_hits,
        last_probe_at, last_confirmed_at, consecutive_failures
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(server_id, carrier) DO UPDATE SET
        direction = excluded.direction,
        short_label = excluded.short_label,
        full_path = excluded.full_path,
        asn_path = excluded.asn_path,
        evidence_note = excluded.evidence_note,
        target_host = excluded.target_host,
        target_ip = excluded.target_ip,
        status = excluded.status,
        candidate_short_label = excluded.candidate_short_label,
        candidate_full_path = excluded.candidate_full_path,
        candidate_asn_path = excluded.candidate_asn_path,
        candidate_hits = excluded.candidate_hits,
        last_probe_at = excluded.last_probe_at,
        last_confirmed_at = excluded.last_confirmed_at,
        consecutive_failures = excluded.consecutive_failures
    `).bind(
      record.server_id,
      record.carrier,
      record.direction,
      record.short_label,
      record.full_path,
      record.asn_path,
      record.evidence_note,
      record.target_host,
      record.target_ip,
      record.status,
      record.candidate_short_label,
      record.candidate_full_path,
      record.candidate_asn_path,
      record.candidate_hits,
      record.last_probe_at,
      record.last_confirmed_at,
      record.consecutive_failures
    ).run();
  }

  return {
    action,
    summary: formatReturnRouteSummary(record, nowMs, staleThresholdMs)
  };
}

export async function getReturnRoutesByServerIds(db, serverIds, options = {}) {
  const result = new Map();
  const ids = Array.from(new Set((Array.isArray(serverIds) ? serverIds : []).map(id => String(id || '').trim()).filter(Boolean)));
  if (!db || ids.length === 0) return result;

  const nowMs = options.now ?? Date.now();
  const staleThresholdMs = options.staleThresholdMs ?? DEFAULT_ROUTE_STALE_MS;
  const placeholders = ids.map(() => '?').join(', ');

  try {
    const query = await db.prepare(
      `SELECT * FROM server_return_routes WHERE server_id IN (${placeholders})`
    ).bind(...ids).all();

    for (const row of query?.results || []) {
      const summary = formatReturnRouteSummary(row, nowMs, staleThresholdMs);
      if (!summary || !VALID_CARRIER_SET.has(summary.carrier)) continue;
      const mapKey = String(row.server_id);
      if (!result.has(mapKey)) result.set(mapKey, {});
      result.get(mapKey)[summary.carrier] = summary;
    }
  } catch (e) {
    const message = e?.message || String(e);
    // 兼容尚未初始化回程表的既有数据库，不阻断主探针查询。
    if (!/no such table/i.test(message)) {
      console.warn('[ReturnRoutes] Failed to read return routes:', message);
    }
  }

  return result;
}

export function attachReturnRoutesToServer(server, routeMap) {
  if (!server || typeof server !== 'object') return server;
  if (!routeMap || typeof routeMap !== 'object' || Object.keys(routeMap).length === 0) {
    return server;
  }

  server.return_routes = routeMap;
  for (const carrier of VALID_RETURN_CARRIERS) {
    const entry = routeMap[carrier];
    if (entry && entry.short_label && entry.last_confirmed_at > 0) {
      server[`route_${carrier}`] = entry.short_label;
    }
  }
  return server;
}

export function attachReturnRoutesToServers(servers, routesByServerId) {
  if (!Array.isArray(servers) || !routesByServerId || routesByServerId.size === 0) {
    return servers;
  }
  for (const server of servers) {
    const routeMap = routesByServerId.get(String(server?.id || ''));
    if (routeMap) attachReturnRoutesToServer(server, routeMap);
  }
  return servers;
}
