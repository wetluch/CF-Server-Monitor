import assert from 'node:assert/strict';
import test from 'node:test';
import { Miniflare } from 'miniflare';

import worker from '../src/index.js';
import { handleRouteReport } from '../src/handlers/routeReport.js';
import { handleServerAPI, handleServersAPI } from '../src/handlers/dashboard.js';
import { generateToken } from '../src/middleware/auth.js';
import { clearAllCaches } from '../src/utils/cache.js';
import {
  DEFAULT_ROUTE_STALE_MS,
  computeNextReturnRouteState,
  deriveServerRouteToken,
  getReturnRoutesByServerIds
} from '../src/utils/returnRoutes.js';

function createMiniflare(name = 'return-routes-test') {
  return new Miniflare({
    modules: true,
    script: 'export default { fetch() { return new Response("OK"); } }',
    d1Databases: { DB: name }
  });
}

async function seedCoreTables(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT
    )
  `).run();
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS servers (
      id TEXT PRIMARY KEY,
      name TEXT,
      server_group TEXT DEFAULT 'Default',
      region TEXT DEFAULT 'US',
      tags TEXT DEFAULT '',
      note TEXT DEFAULT '',
      price TEXT DEFAULT '',
      billing_cycle TEXT DEFAULT 'month',
      auto_renewal TEXT DEFAULT '0',
      currency TEXT DEFAULT '$',
      expire_date TEXT DEFAULT '',
      traffic_limit TEXT DEFAULT '500GB',
      traffic_calc_type TEXT DEFAULT 'total',
      reset_day INTEGER DEFAULT 26,
      is_hidden TEXT DEFAULT '0',
      sort_order INTEGER DEFAULT 0,
      history_partition_id INTEGER DEFAULT 1,
      timestamp INTEGER DEFAULT 0
    )
  `).run();
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS metrics_history (
      id INTEGER PRIMARY KEY,
      timestamp INTEGER,
      cpu REAL,
      ram_used REAL,
      ram_total REAL,
      disk_used REAL,
      disk_total REAL,
      net_in_speed REAL,
      net_out_speed REAL,
      net_rx REAL,
      net_tx REAL,
      net_rx_monthly REAL,
      net_tx_monthly REAL,
      ping_ct INTEGER,
      ping_cu INTEGER,
      ping_cm INTEGER,
      loss_ct INTEGER,
      loss_cu INTEGER,
      loss_cm INTEGER
    )
  `).run();

  await db.prepare(`
    INSERT INTO servers (id, name, sort_order, history_partition_id, timestamp)
    VALUES
      ('zgo-1', 'ZGO-LA-Opt', 1, 1, 1700000000000),
      ('ccs-1', 'CCS-LA-Lite', 2, 2, 1700000000000)
  `).run();
}

function makeReportRequest(payload, token = '') {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  return new Request('https://monitor.example/api/route/report', {
    method: 'POST',
    headers,
    body: JSON.stringify(payload)
  });
}

test('state machine enforces 3x confirmation, conflict reset, out-of-order ignore, target change hold, and failure preservation', () => {
  const t0 = Date.UTC(2026, 11, 28, 2, 0, 0);
  const hour = 3600_000;

  // 1. Initial failure stays untested and never sets confirmed time
  const r0 = computeNextReturnRouteState(null, {
    server_id: 'zgo-1',
    carrier: 'cu',
    probe_at: t0,
    ok: false
  }, t0);
  assert.equal(r0.action, 'failed_preserved');
  assert.equal(r0.record.status, 'untested');
  assert.equal(r0.record.last_confirmed_at, 0);

  // 2. Initial valid trace confirms immediately
  const r1 = computeNextReturnRouteState(r0.record, {
    server_id: 'zgo-1',
    carrier: 'cu',
    probe_at: t0 + hour,
    ok: true,
    short_label: '9929',
    full_path: '10099→9929',
    asn_path: 'AS10099 -> AS9929',
    target_host: 'zj-cu-v4.ip.zstaticcdn.com',
    target_ip: '122.224.0.1'
  }, t0 + hour);
  assert.equal(r1.action, 'confirmed_initial');
  assert.equal(r1.record.status, 'confirmed');
  assert.equal(r1.record.short_label, '9929');
  assert.equal(r1.record.full_path, '10099→9929');
  assert.equal(r1.record.last_confirmed_at, t0 + hour);

  // 3. Out-of-order stale report is ignored without mutating state
  const rOld = computeNextReturnRouteState(r1.record, {
    server_id: 'zgo-1',
    carrier: 'cu',
    probe_at: t0 + 1000,
    ok: true,
    short_label: '4837',
    full_path: '4837'
  }, t0 + 2 * hour);
  assert.equal(rOld.action, 'ignored_out_of_order');
  assert.equal(rOld.record.full_path, '10099→9929');
  assert.equal(rOld.record.last_probe_at, t0 + hour);

  // 4. Route change candidate hit #1 -> pending_confirm, keeps confirmed path & timestamp
  const r2 = computeNextReturnRouteState(r1.record, {
    server_id: 'zgo-1',
    carrier: 'cu',
    probe_at: t0 + 2 * hour,
    ok: true,
    short_label: '4837',
    full_path: '4837',
    asn_path: 'AS4837'
  }, t0 + 2 * hour);
  assert.equal(r2.action, 'pending_confirm_started');
  assert.equal(r2.record.status, 'pending_confirm');
  assert.equal(r2.record.full_path, '10099→9929');
  assert.equal(r2.record.last_confirmed_at, t0 + hour);
  assert.equal(r2.record.candidate_full_path, '4837');
  assert.equal(r2.record.candidate_hits, 1);

  // 5. Candidate hit #2 -> still pending_confirm
  const r3 = computeNextReturnRouteState(r2.record, {
    server_id: 'zgo-1',
    carrier: 'cu',
    probe_at: t0 + 2 * hour + 120_000,
    ok: true,
    short_label: '4837',
    full_path: '4837',
    asn_path: 'AS4837'
  }, t0 + 2 * hour + 120_000);
  assert.equal(r3.action, 'pending_confirm_progress');
  assert.equal(r3.record.status, 'pending_confirm');
  assert.equal(r3.record.candidate_hits, 2);
  assert.equal(r3.record.full_path, '10099→9929');

  // 6. Conflicting third path resets candidate_hits to 1 without replacing confirmed value
  const rConflict = computeNextReturnRouteState(r3.record, {
    server_id: 'zgo-1',
    carrier: 'cu',
    probe_at: t0 + 2 * hour + 240_000,
    ok: true,
    short_label: '163',
    full_path: '163'
  }, t0 + 2 * hour + 240_000);
  assert.equal(rConflict.action, 'pending_confirm_started');
  assert.equal(rConflict.record.candidate_full_path, '163');
  assert.equal(rConflict.record.candidate_hits, 1);
  assert.equal(rConflict.record.full_path, '10099→9929');

  // 7. Three consistent hits of 4837 replace confirmed route
  const c1 = computeNextReturnRouteState(rConflict.record, {
    server_id: 'zgo-1', carrier: 'cu', probe_at: t0 + 3 * hour, ok: true, short_label: '4837', full_path: '4837'
  }, t0 + 3 * hour);
  const c2 = computeNextReturnRouteState(c1.record, {
    server_id: 'zgo-1', carrier: 'cu', probe_at: t0 + 3 * hour + 60_000, ok: true, short_label: '4837', full_path: '4837'
  }, t0 + 3 * hour + 60_000);
  const c3 = computeNextReturnRouteState(c2.record, {
    server_id: 'zgo-1', carrier: 'cu', probe_at: t0 + 3 * hour + 120_000, ok: true, short_label: '4837', full_path: '4837'
  }, t0 + 3 * hour + 120_000);
  assert.equal(c3.action, 'replaced_confirmed');
  assert.equal(c3.record.status, 'confirmed');
  assert.equal(c3.record.full_path, '4837');
  assert.equal(c3.record.candidate_hits, 0);
  assert.equal(c3.record.last_confirmed_at, t0 + 3 * hour + 120_000);

  // 8. Target IP change holds replacement and marks pending_confirm
  const rTarget = computeNextReturnRouteState(c3.record, {
    server_id: 'zgo-1',
    carrier: 'cu',
    probe_at: t0 + 4 * hour,
    ok: true,
    target_changed: true,
    target_ip: '122.224.99.9',
    short_label: '163',
    full_path: '163'
  }, t0 + 4 * hour);
  assert.equal(rTarget.action, 'target_changed_hold');
  assert.equal(rTarget.record.full_path, '4837');
  assert.equal(rTarget.record.status, 'pending_confirm');
  assert.equal(rTarget.record.last_confirmed_at, c3.record.last_confirmed_at);

  // 9. Two consecutive failures degrade to stale while preserving confirmed path
  const f1 = computeNextReturnRouteState(c3.record, {
    server_id: 'zgo-1', carrier: 'cu', probe_at: t0 + 5 * hour, ok: false
  }, t0 + 5 * hour);
  assert.equal(f1.record.status, 'confirmed');
  assert.equal(f1.record.consecutive_failures, 1);
  assert.equal(f1.record.last_confirmed_at, c3.record.last_confirmed_at);

  const f2 = computeNextReturnRouteState(f1.record, {
    server_id: 'zgo-1', carrier: 'cu', probe_at: t0 + 6 * hour, ok: false
  }, t0 + 6 * hour);
  assert.equal(f2.record.status, 'stale');
  assert.equal(f2.record.consecutive_failures, 2);
  assert.equal(f2.record.full_path, '4837');
  assert.equal(f2.record.last_confirmed_at, c3.record.last_confirmed_at);
});

test('per-server token enforces strict isolation and rejects cross-server or unauthorized writes', async () => {
  const mf = createMiniflare('return-routes-auth');
  clearAllCaches();
  try {
    const db = await mf.getD1Database('DB');
    await seedCoreTables(db);
    const env = { DB: db, API_SECRET: 'test-api-secret-value', ROUTE_REPORT_SECRET: 'dedicated-route-secret' };

    const zgoToken = await deriveServerRouteToken(env, 'zgo-1');
    const ccsToken = await deriveServerRouteToken(env, 'ccs-1');
    assert.notEqual(zgoToken, ccsToken);

    // Missing token -> 401
    const res401 = await handleRouteReport(makeReportRequest({
      server_id: 'zgo-1', carrier: 'ct', ok: true, short_label: 'CN2 GIA', full_path: 'CN2 GIA'
    }), env);
    assert.equal(res401.status, 401);

    // Cross-server token (CCS token trying to write ZGO) -> 403
    const res403 = await handleRouteReport(makeReportRequest({
      server_id: 'zgo-1', carrier: 'ct', ok: true, short_label: 'CN2 GIA', full_path: 'CN2 GIA'
    }, ccsToken), env);
    assert.equal(res403.status, 403);

    // Using raw API_SECRET or admin token as route token -> 403
    const resRawSecret = await handleRouteReport(makeReportRequest({
      server_id: 'zgo-1', carrier: 'ct', ok: true, short_label: 'CN2 GIA', full_path: 'CN2 GIA'
    }, env.API_SECRET), env);
    assert.equal(resRawSecret.status, 403);

    // Batch payload attempting cross-server smuggling inside items -> 403
    const resSmuggle = await handleRouteReport(makeReportRequest({
      server_id: 'zgo-1',
      routes: [
        { carrier: 'ct', ok: true, short_label: 'CN2 GIA', full_path: 'CN2 GIA' },
        { server_id: 'ccs-1', carrier: 'cu', ok: true, short_label: '4837', full_path: '4837' }
      ]
    }, zgoToken), env);
    assert.equal(resSmuggle.status, 403);

    // Non-return direction rejected -> 400
    const resGo = await handleRouteReport(makeReportRequest({
      server_id: 'zgo-1', carrier: 'ct', direction: 'outbound', ok: true, short_label: 'CN2', full_path: 'CN2'
    }, zgoToken), env);
    assert.equal(resGo.status, 400);

    // Invalid carrier rejected -> 400
    const resCarrier = await handleRouteReport(makeReportRequest({
      server_id: 'zgo-1', carrier: 'bd', ok: true, short_label: 'BGP', full_path: 'BGP'
    }, zgoToken), env);
    assert.equal(resCarrier.status, 400);

    // Unknown server_id with matching token -> 404
    const ghostToken = await deriveServerRouteToken(env, 'ghost-99');
    const res404 = await handleRouteReport(makeReportRequest({
      server_id: 'ghost-99', carrier: 'ct', ok: true, short_label: '163', full_path: '163'
    }, ghostToken), env);
    assert.equal(res404.status, 404);

    // Valid batch write for ZGO's 3 carriers -> 200
    const now = Date.UTC(2026, 11, 28, 12, 0, 0);
    const res200 = await handleRouteReport(makeReportRequest({
      server_id: 'zgo-1',
      routes: [
        { carrier: 'ct', probe_at: now, ok: true, short_label: 'CN2 GIA', full_path: 'CN2 GIA', asn_path: 'AS4809', target_host: 'zj-ct-v4.ip.zstaticcdn.com' },
        { carrier: 'cu', probe_at: now, ok: true, short_label: '9929', full_path: '10099→9929', asn_path: 'AS10099 -> AS9929', target_host: 'zj-cu-v4.ip.zstaticcdn.com' },
        { carrier: 'cm', probe_at: now, ok: true, short_label: 'CMIN2', full_path: 'CMIN2', asn_path: 'AS58807', target_host: 'zj-cm-v4.ip.zstaticcdn.com' }
      ]
    }, zgoToken), env, { now });
    assert.equal(res200.status, 200);
    const body = await res200.json();
    assert.equal(body.ok, true);
    assert.equal(body.results.ct.summary.status, 'confirmed');
    assert.equal(body.results.cu.summary.short_label, '9929');
    assert.equal(body.results.cu.summary.full_path, '10099→9929');
    assert.equal(body.results.cm.summary.short_label, 'CMIN2');

    // Time-based stale degradation when reading past threshold
    const freshMap = await getReturnRoutesByServerIds(db, ['zgo-1'], { now: now + 3600_000 });
    assert.equal(freshMap.get('zgo-1').ct.stale, false);
    assert.equal(freshMap.get('zgo-1').ct.status, 'confirmed');

    const staleMap = await getReturnRoutesByServerIds(db, ['zgo-1'], { now: now + DEFAULT_ROUTE_STALE_MS + 60_000 });
    assert.equal(staleMap.get('zgo-1').ct.stale, true);
    assert.equal(staleMap.get('zgo-1').ct.status, 'stale');
    assert.equal(staleMap.get('zgo-1').ct.full_path, 'CN2 GIA');
  } finally {
    clearAllCaches();
    await mf.dispose();
  }
});

test('dashboard private boundary and graceful degradation merge return routes without breaking uninitialized DBs', async () => {
  const mf = createMiniflare('return-routes-dashboard');
  clearAllCaches();
  try {
    const db = await mf.getD1Database('DB');
    await seedCoreTables(db);
    const env = { DB: db, API_SECRET: 'test-api-secret-value' };
    const privateSys = {
      is_public: 'false',
      show_three_net_details: 'true',
      show_price: 'true',
      show_expire: 'true',
      show_tf: 'true'
    };

    // 1. Before server_return_routes table even exists, authenticated read degrades cleanly with 200
    const adminJwt = await generateToken(env, privateSys);
    const authedReq = new Request('https://monitor.example/api/servers', {
      headers: { Authorization: `Bearer ${adminJwt}` }
    });
    const resInit = await handleServersAPI(authedReq, env, privateSys);
    assert.equal(resInit.status, 200);
    const initPayload = await resInit.json();
    assert.equal(initPayload.servers.length, 2);
    assert.equal(initPayload.servers[0].return_routes, undefined);

    // 2. Write routes through worker fetch route (bypassing Turnstile)
    const zgoToken = await deriveServerRouteToken(env, 'zgo-1');
    const ccsToken = await deriveServerRouteToken(env, 'ccs-1');
    const now = Date.now();

    const writeZgo = await worker.fetch(makeReportRequest({
      server_id: 'zgo-1',
      routes: [
        { carrier: 'ct', probe_at: now, ok: true, short_label: 'CN2 GIA', full_path: 'CN2 GIA', asn_path: 'AS4809' },
        { carrier: 'cu', probe_at: now, ok: true, short_label: '9929', full_path: '10099→9929', asn_path: 'AS10099 -> AS9929' },
        { carrier: 'cm', probe_at: now, ok: true, short_label: 'CMIN2', full_path: 'CMIN2', asn_path: 'AS58807' }
      ]
    }, zgoToken), env, {});
    assert.equal(writeZgo.status, 200);

    // CCS writes an unidentified ct trace -> status 'unknown', must NOT populate route_ct
    const writeCcs = await worker.fetch(makeReportRequest({
      server_id: 'ccs-1',
      carrier: 'ct',
      probe_at: now,
      ok: true,
      unidentified: true,
      evidence_note: 'missing domestic backbone hop'
    }, ccsToken), env, {});
    assert.equal(writeCcs.status, 200);

    // 3. Unauthenticated private read MUST stay 401 and leak zero route info
    const anonServers = await handleServersAPI(new Request('https://monitor.example/api/servers'), env, privateSys);
    assert.equal(anonServers.status, 401);
    const anonDetail = await handleServerAPI(new Request('https://monitor.example/api/server?id=zgo-1'), env, privateSys);
    assert.equal(anonDetail.status, 401);

    // 4. Authenticated /api/servers and /api/server merge return_routes + route_ct/cu/cm
    const resList = await handleServersAPI(authedReq, env, privateSys);
    assert.equal(resList.status, 200);
    const listData = await resList.json();
    const zgo = listData.servers.find(s => s.id === 'zgo-1');
    const ccs = listData.servers.find(s => s.id === 'ccs-1');

    assert.equal(zgo.route_ct, 'CN2 GIA');
    assert.equal(zgo.route_cu, '9929');
    assert.equal(zgo.route_cm, 'CMIN2');
    assert.equal(zgo.return_routes.cu.full_path, '10099→9929');
    assert.equal(zgo.return_routes.cu.status, 'confirmed');
    assert.equal(zgo.return_routes.cu.stale, false);

    assert.equal(ccs.route_ct, undefined);
    assert.equal(ccs.return_routes.ct.status, 'unknown');
    assert.equal(ccs.return_routes.ct.short_label, '');

    const resDetail = await handleServerAPI(new Request('https://monitor.example/api/server?id=zgo-1', {
      headers: { Authorization: `Bearer ${adminJwt}` }
    }), env, privateSys);
    assert.equal(resDetail.status, 200);
    const detailData = await resDetail.json();
    assert.equal(detailData.route_cu, '9929');
    assert.equal(detailData.return_routes.cu.full_path, '10099→9929');
    assert.equal(detailData.return_routes.cu.asn_path, 'AS10099→AS9929');
  } finally {
    clearAllCaches();
    await mf.dispose();
  }
});
