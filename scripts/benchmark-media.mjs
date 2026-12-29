import { collectMediaObservations } from '../src/content/dom-collector.ts';
import { performance } from 'node:perf_hooks';

const baseURI = 'https://fixture.invalid/';
function element(attr, url) {
  return {
    baseURI, attributes: [], closest: () => null, hasAttribute: () => false,
    getAttribute: key => key === attr ? url : null,
  };
}
const files = ['payroll.pdf', '.env', 'video.m3u8', 'stream.mpd'];
const anchors = files.map(file => element('href', file));
const warmup = 5;
const samples = 25;
function distribution(values) {
  values.sort((a, b) => a - b);
  const percentile = p => values[Math.ceil(values.length * p) - 1];
  return { median: percentile(0.5), p95: percentile(0.95) };
}

for (const suffix of ['.png', '']) {
  const images = Array.from({ length: 5000 }, (_, i) => element('src', 'image-' + i + suffix));
  globalThis.document = {
    baseURI, querySelectorAll: selector => selector === 'img' ? images : selector === 'a[href]' ? anchors : [],
  };
  const durations = [];
  const heapChanges = [];
  for (let run = 0; run < warmup + samples; run++) {
    const before = process.memoryUsage().heapUsed;
    const start = performance.now();
    const batch = collectMediaObservations();
    const elapsed = performance.now() - start;
    const delta = process.memoryUsage().heapUsed - before;
    const retained = new Set(batch.candidates.map(candidate => candidate.rawUrl));
    if (batch.rawCandidateCount !== 5004 || batch.imageDrops !== 4600 ||
        !files.every(file => retained.has(baseURI + file))) throw new Error('Unexpected collector coverage');
    if (run >= warmup) {
      durations.push(elapsed);
      heapChanges.push(delta);
    }
  }
  console.log(JSON.stringify({
    fixture: suffix || 'extensionless', runtime: process.version, warmup, samples,
    elapsedMs: distribution(durations), heapDeltaBytes: distribution(heapChanges),
  }));
}
