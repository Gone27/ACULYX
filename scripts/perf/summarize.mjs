/**
 * V5 Performance Benchmark Summarizer & Gate Evaluator (Section 4).
 * Computes exact median, p95 (`ceil(0.95 * n)`), max, relative change,
 * retained memory (`settled - baseline`), paired shadow delta, and release gates.
 */

export function computePercentileStats(values) {
  const valid = values.filter((v) => typeof v === 'number' && Number.isFinite(v));
  const sorted = [...valid].sort((a, b) => a - b);
  const n = sorted.length;
  if (n === 0) {
    return { count: 0, median: null, p95: null, max: null, min: null };
  }
  const mid = Math.floor(n / 2);
  const median = n % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const p95Idx = Math.max(0, Math.min(n - 1, Math.ceil(0.95 * n) - 1));
  return {
    count: n,
    median,
    p95: sorted[p95Idx],
    max: sorted[n - 1],
    min: sorted[0],
  };
}

export function computeRelativeChange(baseline, candidate) {
  if (typeof baseline !== 'number' || typeof candidate !== 'number' || !Number.isFinite(baseline) || !Number.isFinite(candidate)) {
    return { kind: 'unavailable', percent: null, absoluteDiff: null };
  }
  const absoluteDiff = candidate - baseline;
  if (baseline === 0) {
    return { kind: 'zero_baseline', percent: null, absoluteDiff };
  }
  return {
    kind: 'percent',
    percent: (100 * absoluteDiff) / baseline,
    absoluteDiff,
  };
}

export function computeRetainedMemory(baselineHeapBytes, settledHeapBytes) {
  if (
    typeof baselineHeapBytes !== 'number' ||
    typeof settledHeapBytes !== 'number' ||
    !Number.isFinite(baselineHeapBytes) ||
    !Number.isFinite(settledHeapBytes)
  ) {
    return 'unavailable';
  }
  return settledHeapBytes - baselineHeapBytes;
}

export function computePairedShadowCost(disabledTimesMs, enabledTimesMs) {
  const n = Math.min(disabledTimesMs.length, enabledTimesMs.length);
  const deltas = [];
  for (let i = 0; i < n; i++) {
    const d = disabledTimesMs[i];
    const e = enabledTimesMs[i];
    if (typeof d === 'number' && typeof e === 'number' && Number.isFinite(d) && Number.isFinite(e)) {
      // Preserve negative deltas as measured per protocol.
      deltas.push(e - d);
    }
  }
  return {
    pairedCount: deltas.length,
    stats: computePercentileStats(deltas),
    deltas,
  };
}

/**
 * Evaluates all matched performance runs and enforces every Section 4 release gate.
 * Timed-out or failed trials remain in the denominator cleanly.
 */
export function summarizePerformanceRuns(records, options = {}) {
  const minWarmSamplesPerRun = options.minWarmSamplesPerRun ?? 25;
  const shadowAssetDeltaBytes = options.shadowAssetDeltaBytes ?? 0;
  const privacyFailures = options.privacyFailures ?? 0;

  // Group by (browser, workload, build_id, cold_or_warm, run)
  const grouped = new Map();
  for (const r of records) {
    const key = `${r.browser}|${r.workload}|${r.build_id}|${r.cold_or_warm}|${r.run}`;
    let bucket = grouped.get(key);
    if (!bucket) {
      bucket = {
        browser: r.browser,
        workload: r.workload,
        build_id: r.build_id,
        cold_or_warm: r.cold_or_warm,
        run: r.run,
        totalTrials: 0,
        validTrials: 0,
        durations: [],
        bytesList: [],
        longestTasks: [],
        tasksOver50ms: 0,
        retainedMemorySamples: [],
      };
      grouped.set(key, bucket);
    }
    bucket.totalTrials++;
    if (r.status === 'ok' && typeof r.duration_ms === 'number' && Number.isFinite(r.duration_ms)) {
      bucket.validTrials++;
      bucket.durations.push(r.duration_ms);
    }
    if (typeof r.bytes === 'number' && Number.isFinite(r.bytes)) bucket.bytesList.push(r.bytes);
    if (typeof r.longest_task_ms === 'number' && Number.isFinite(r.longest_task_ms)) {
      bucket.longestTasks.push(r.longest_task_ms);
      if (r.longest_task_ms > 50) bucket.tasksOver50ms++;
    }
    const retained = computeRetainedMemory(r.baseline_heap_bytes, r.settled_heap_bytes);
    if (retained !== 'unavailable') bucket.retainedMemorySamples.push(retained);
  }

  const summaries = [];
  for (const bucket of grouped.values()) {
    const durationStats = computePercentileStats(bucket.durations);
    const isWarm = bucket.cold_or_warm === 'warm';
    const conclusive = isWarm ? bucket.validTrials >= minWarmSamplesPerRun : bucket.validTrials > 0;
    summaries.push({
      browser: bucket.browser,
      workload: bucket.workload,
      build_id: bucket.build_id,
      cold_or_warm: bucket.cold_or_warm,
      run: bucket.run,
      totalTrials: bucket.totalTrials,
      validTrials: bucket.validTrials,
      conclusive,
      status: conclusive ? 'verified' : 'inconclusive',
      durationMs: durationStats,
      maxBytes: bucket.bytesList.length > 0 ? Math.max(...bucket.bytesList) : null,
      longestTaskMs: bucket.longestTasks.length > 0 ? Math.max(...bucket.longestTasks) : null,
      tasksOver50ms: bucket.tasksOver50ms,
      retainedHeapMedian:
        bucket.retainedMemorySamples.length > 0
          ? computePercentileStats(bucket.retainedMemorySamples).median
          : 'unavailable',
    });
  }

  const gateViolations = [];
  if (privacyFailures > 0) {
    gateViolations.push({ gate: 'privacy_boundary', decision: 'BLOCK_RELEASE', detail: `${privacyFailures} unauthorized/stale failure(s)` });
  }
  const anyExtensionLongTask = summaries.some((s) => s.build_id !== 'disabled-control' && s.tasksOver50ms > 0);
  if (anyExtensionLongTask) {
    gateViolations.push({ gate: 'long_tasks_over_50ms', decision: 'INVESTIGATE_TRACE', detail: 'One or more extension runs observed >50ms task(s)' });
  }
  if (shadowAssetDeltaBytes > 100 * 1024) {
    gateViolations.push({ gate: 'compressed_asset_delta', decision: 'KEEP_MODEL_DISABLED', detail: `${shadowAssetDeltaBytes} bytes exceeds 100 KiB` });
  }

  return {
    summaries,
    gateViolations,
    unverifiedCount: summaries.filter((s) => !s.conclusive || s.retainedHeapMedian === 'unavailable').length,
  };
}
