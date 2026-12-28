import test from 'node:test';
import assert from 'node:assert/strict';

import { HISTORY_METRIC_AGGREGATION_POLICY } from '../src/utils/historyFields.js';
import {
  applyHistoryMetricAggregates,
  collectHistoryMetricAggregates,
  mergeHistoryMetricAggregates
} from '../src/handlers/update.js';

test('net_in_speed and net_out_speed aggregate by window mean instead of single-second max', () => {
  assert.equal(HISTORY_METRIC_AGGREGATION_POLICY.net_in_speed, 'avg');
  assert.equal(HISTORY_METRIC_AGGREGATION_POLICY.net_out_speed, 'avg');

  // Simulate 1-second 6 MB/s burst + 59 idle 0 B/s samples inside a 60s window
  const burst = [{ metrics: { net_in_speed: 6_000_000, net_out_speed: 6_000_000, cpu: 10 } }];
  const idle = Array.from({ length: 59 }, () => ({
    metrics: { net_in_speed: 0, net_out_speed: 0, cpu: 1 }
  }));

  const agg = mergeHistoryMetricAggregates(
    collectHistoryMetricAggregates(burst),
    collectHistoryMetricAggregates(idle)
  );
  const result = applyHistoryMetricAggregates(
    { net_in_speed: 0, net_out_speed: 0, cpu: 1 },
    agg
  );

  assert.equal(Math.round(result.net_in_speed), 100_000);
  assert.equal(Math.round(result.net_out_speed), 100_000);
});
