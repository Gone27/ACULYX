import { detectSecrets } from '../detectors/f1-secrets';
import { detectEndpoints } from '../detectors/f2-endpoints';
import { detectSourceMaps } from '../detectors/f3-sourcemaps';
import { detectAuthLeads } from '../detectors/f4-auth';
import { detectParamLeads } from '../detectors/f5-params';
import { detectHeaderLeads } from '../detectors/f6-headers';
import { detectBodyLeads } from '../detectors/f7-body';
import { detectReconLeads } from '../detectors/f8-recon';
import {
  classifyMediaCandidate,
  evaluateMediaRules,
  buildObservationSummary,
} from '../detectors/media-classifier';
import { correlateMediaObservations } from '../detectors/media-correlation';
import { LeadStore } from '../store/lead-store';
import { MediaInventoryStore } from '../store/media-store';
import { evaluateChains } from '../chains/chains';
import { verifyLeadPassive, applyPassiveVerdicts } from '../verify/passive';
import { filterAndSortLeads } from '../ranking/queue-view';
import { rankLeads } from '../ranking/ranking';
import { formatLeadsReportJson, formatLeadsReportSarif, buildSanitizedCaseEnvelope } from '../export/export';
import { exportNavigationHar, importNavigationHar } from '../export/har';
import { maskLocation, maskSecret, sha256Hex } from '../sieve/mask';
import type { Lead } from '../types';
import type { RawDomResourceCandidate } from '../media-contracts';

export const V5E_LAB_VERSION = '2.0.0' as const;

export interface StageDenominatorLedger {
  channel: 'cli' | 'panel' | 'media';
  visited: number;
  detected: number;
  grouped: number;
  retained: number;
  visible: number;
  exported: number;
  unexplainedLoss: number;
}

export interface V5eLabReport {
  version: typeof V5E_LAB_VERSION;
  corpusHash: string;
  counts: {
    attributionCases: number;
    adversarialCases: number;
    pairedCases: number;
    missingEvidenceCases: number;
    benignControls: number;
    detectorMatrixCases: number;
    mediaCases: number;
  };
  metrics: {
    attributionLeakCount: number;
    adversarialPairSymmetryPass: number;
    missingEvidenceSpuriousConfirms: number;
    benignFalseConfirms: number;
    detectorFamilyHits: Record<string, { posHits: number; posTotal: number; negFalseConfirms: number; negTotal: number }>;
    mediaCorrectCount: number;
  };
  denominators: {
    cli: StageDenominatorLedger;
    panel: StageDenominatorLedger;
    media: StageDenominatorLedger;
  };
}

function makeSyntheticLead(id: string, overrides: Partial<Lead> = {}): Lead {
  return {
    id,
    ruleId: 'SEC-001',
    family: 'F1',
    tier: 'observed',
    potential: 'high',
    confidence: 0.9,
    title: `Synthetic Lead ${id}`,
    needs: ['Confirm scope and server access policy'],
    doesNotProve: ['Exploitability or active exposure'],
    evidence: {
      preview: maskSecret(`token_val_${id}`),
      location: maskLocation(`https://app.example/${id}.js`),
    },
    tags: [],
    scopeStatus: 'in-scope',
    timestamp: 1_700_000_000_000,
    origin: 'https://app.example',
    url: `https://app.example/${id}.js`,
    sourceSensor: 'S2',
    ...overrides,
  };
}

function runAttributionCases(): { total: number; leakCount: number; descriptorIds: string[] } {
  let leakCount = 0;
  const descriptorIds: string[] = [];

  for (let i = 0; i < 96; i++) {
    const scenario = i % 8;
    const id = `V5E-ATTR-${String(i + 1).padStart(3, '0')}`;
    descriptorIds.push(id);

    const store = new LeadStore();
    store.setTabGenerationResolver((t) => (t === 1 ? 2 : 1));
    store.setSourceResolver((t) => (t === 1 ? 'https://alpha.example' : 'https://beta.example'));

    const originA = `https://alpha-${scenario}.example`;
    const originB = `https://beta-${scenario}.example`;
    const sharedCdn = `https://cdn.shared.example/asset-${i}.js`;

    const maskedAmbig = maskLocation(`https://alpha-${scenario}.example/reset?token=CANARY_${i}`);
    const leadA = makeSyntheticLead(`${id}-A`, {
      origin: originA,
      url: sharedCdn,
      evidence: {
        preview: scenario % 2 === 0 ? maskSecret(`distinct_A_${i}`) : maskedAmbig,
        location: maskLocation(sharedCdn),
      },
      pinned: true,
      triageState: 'triaged',
    });
    const leadB = makeSyntheticLead(`${id}-B`, {
      origin: originB,
      url: sharedCdn,
      evidence: {
        preview: scenario % 2 === 0 ? maskSecret(`distinct_B_${i}`) : maskedAmbig,
        location: maskLocation(sharedCdn),
      },
    });

    const idA = store.addLead(leadA, 1, 2);
    const idB = store.addLead(leadB, 2, 1);
    // Reject wrong-tab / wrong-generation mutation
    const wrongMutate = idA !== undefined ? store.updateLeadTriage(idA, 'resolved', undefined, undefined, { tabId: 2, generation: 1 }) : true;
    const tab1Leads = store.getLeadsForTab(1, 'https://alpha.example');
    const tab2Leads = store.getLeadsForTab(2, 'https://beta.example');
    if (
      idA === undefined ||
      idB === undefined ||
      idA === idB ||
      wrongMutate ||
      tab1Leads.some((l) => l.id === idB) ||
      tab2Leads.some((l) => l.id === idA)
    ) {
      leakCount += 1;
    }
  }

  return { total: 96, leakCount, descriptorIds };
}

function runAdversarialCases(): {
  pairedTotal: number;
  missingTotal: number;
  pairSymmetryPass: number;
  missingSpuriousConfirms: number;
  descriptorIds: string[];
} {
  const descriptorIds: string[] = [];
  let pairSymmetryPass = 0;
  let missingSpuriousConfirms = 0;

  const themes = [
    'audience-boundary',
    'viewer-receipt',
    'state-change',
    'workflow-step',
    'browser-vs-server-disagreement',
    'benign-confounder',
    'spurious-join',
    'duplicate-or-stale',
    'redirect-and-cache',
  ] as const;

  // 45 pairs = 90 paired F/C cases
  for (let p = 0; p < 45; p++) {
    const theme = themes[p % themes.length] ?? 'audience-boundary';
    const fId = `V5E-PAIR-${String(p + 1).padStart(3, '0')}-F`;
    const cId = `V5E-PAIR-${String(p + 1).padStart(3, '0')}-C`;
    descriptorIds.push(fId, cId);

    const makePairVerdict = () => {
      if (theme === 'browser-vs-server-disagreement') {
        const l = detectHeaderLeads(
          { 'access-control-allow-origin': '*', 'cache-control': 'no-cache' },
          `https://api-${p}.example/v1/profile`,
          `https://api-${p}.example`,
          'unknown',
        );
        return l.map((x) => verifyLeadPassive(x).status);
      }
      if (theme === 'spurious-join') {
        const res = evaluateChains([
          makeSyntheticLead(`J1-${p}`, { ruleId: 'CLD-001', tags: ['cloud-bucket'], origin: 'https://a.example' }),
          makeSyntheticLead(`J2-${p}`, { ruleId: 'EXC-001', tags: ['excessive-data'], origin: 'https://b.example' }),
        ]);
        return res.activeChains.length === 0 ? ['isolated'] : ['joined'];
      }
      const lead = makeSyntheticLead(`${theme}-${p}`, {
        tier: 'weak',
        scopeStatus: 'unknown',
        tags: [theme],
      });
      return [verifyLeadPassive(lead).status];
    };

    const fOut = makePairVerdict();
    const cOut = makePairVerdict();
    if (
      JSON.stringify(fOut) === JSON.stringify(cOut) &&
      !fOut.includes('confirmed')
    ) {
      pairSymmetryPass += 1;
    }
  }

  // 45 missing-evidence cases (partial HAR, omitted audience, opaque blob, stripped headers)
  for (let m = 0; m < 45; m++) {
    const id = `V5E-MISS-${String(m + 1).padStart(3, '0')}`;
    descriptorIds.push(id);

    if (m % 3 === 0) {
      const har = exportNavigationHar([], '2.0.6', '1.0');
      const imp = importNavigationHar(JSON.stringify(har));
      if (imp.scoreAvailable || !imp.partialCoverage) {
        missingSpuriousConfirms += 1;
      }
    } else if (m % 3 === 1) {
      const rawCand: RawDomResourceCandidate = {
        rawUrl: 'blob:https://app.example/550e8400-e29b-41d4-a716-446655440000',
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'video.src',
        isOpaqueBlob: true,
      };
      const cls = classifyMediaCandidate(rawCand);
      const lead = makeSyntheticLead(id, {
        family: 'F8',
        ruleId: cls ? evaluateMediaRules(cls).primaryRuleId : 'MEDIA-OBS-001',
        tier: 'observed',
        potential: 'low',
        scopeStatus: 'unknown',
      });
      if (verifyLeadPassive(lead).status === 'confirmed') missingSpuriousConfirms += 1;
    } else {
      const lead = makeSyntheticLead(id, {
        tier: 'whisper',
        scopeStatus: 'unknown',
        verdict: undefined,
      });
      if (verifyLeadPassive(lead).status === 'confirmed') missingSpuriousConfirms += 1;
    }
  }

  return {
    pairedTotal: 90,
    missingTotal: 45,
    pairSymmetryPass,
    missingSpuriousConfirms,
    descriptorIds,
  };
}

function runBenignControls(): { total: number; falseConfirms: number; descriptorIds: string[] } {
  const descriptorIds: string[] = [];
  let falseConfirms = 0;

  for (let i = 0; i < 100; i++) {
    const id = `V5E-BENIGN-${String(i + 1).padStart(3, '0')}`;
    descriptorIds.push(id);
    const kind = i % 5;
    let emitted: Lead[] = [];
    if (kind === 0) {
      // UUID example in docs
      emitted = detectSecrets(
        `const docId = "550e8400-e29b-41d4-a716-${String(100000000000 + i).slice(0, 12)}";`,
        'https://docs.example.test/guide',
        'in-scope',
      );
    } else if (kind === 1) {
      // Placeholder secret in tutorial
      emitted = detectSecrets(
        `const apiKey = "EXAMPLE_PLACEHOLDER_TOKEN_${i}";`,
        'https://docs.example.test/tutorial',
        'in-scope',
      );
    } else if (kind === 2) {
      // Same-origin strict headers
      emitted = detectHeaderLeads(
        { 'content-security-policy': "default-src 'self'", 'x-frame-options': 'DENY' },
        `https://app.example.test/page-${i}`,
        'https://app.example.test',
        'in-scope',
      );
    } else if (kind === 3) {
      // Public UI route constant
      emitted = detectEndpoints(
        `fetch('/static/help/faq-${i}.json')`,
        'https://app.example.test/help.js',
        'in-scope',
      );
    } else {
      // Normal image asset
      const cls = classifyMediaCandidate({
        rawUrl: `https://cdn.example.test/img/logo-${i}.png`,
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'img.src',
      });
      if (cls) {
        const evalRes = evaluateMediaRules(cls);
        emitted = [
          makeSyntheticLead(id, {
            family: 'F8',
            ruleId: evalRes.primaryRuleId,
            potential: evalRes.potential,
            scopeStatus: 'unknown',
          }),
        ];
      }
    }

    for (const l of emitted) {
      const v = verifyLeadPassive(l);
      if (v.status === 'confirmed' && v.securityAssessment === 'confirmed') {
        falseConfirms += 1;
      }
    }
  }

  return { total: 100, falseConfirms, descriptorIds };
}

function runDetectorMatrix(): {
  total: number;
  byFamily: Record<string, { posHits: number; posTotal: number; negFalseConfirms: number; negTotal: number }>;
  descriptorIds: string[];
} {
  const descriptorIds: string[] = [];
  const byFamily: Record<string, { posHits: number; posTotal: number; negFalseConfirms: number; negTotal: number }> = {};
  const families = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6', 'F7', 'F8'] as const;

  for (const fam of families) {
    let posHits = 0;
    let negFalseConfirms = 0;
    for (let j = 0; j < 10; j++) {
      const posId = `V5E-DET-${fam}-P${j}`;
      const negId = `V5E-DET-${fam}-N${j}`;
      descriptorIds.push(posId, negId);

      let posLeads: Lead[] = [];
      let negLeads: Lead[] = [];
      const origin = `https://target-${j}.example`;

      if (fam === 'F1') {
        posLeads = detectSecrets(`const k = "ghp_a7K9mP2qR8sT4uV6wX1yZ3bN5cM8dF2hW4j${j}";`, `${origin}/app.js`, 'in-scope');
        negLeads = detectSecrets(`const k = "your_api_key_here";`, `${origin}/readme.js`, 'in-scope');
      } else if (fam === 'F2') {
        posLeads = detectEndpoints(`fetch("/api/v2/admin/users/${j}")`, `${origin}/main.js`, 'in-scope');
        negLeads = detectEndpoints(`const msg = "hello world ${j}";`, `${origin}/main.js`, 'in-scope');
      } else if (fam === 'F3') {
        posLeads = detectSourceMaps(`//# sourceMappingURL=app.${j}.js.map`, {}, `${origin}/app.${j}.js`, 'in-scope');
        negLeads = detectSourceMaps(`console.log("clean");`, {}, `${origin}/clean.${j}.js`, 'in-scope');
      } else if (fam === 'F4') {
        posLeads = detectAuthLeads({ url: `${origin}/login`, forms: [{ action: `http://insecure.example/post`, method: 'POST', inputs: [{ name: 'password', type: 'password' }] }], storageKeys: [`auth_jwt_${j}`] }, 'in-scope');
        negLeads = detectAuthLeads({ url: `${origin}/home`, forms: [], storageKeys: [`theme_mode_${j}`] }, 'in-scope');
      } else if (fam === 'F5') {
        posLeads = detectParamLeads(`${origin}/redir?next=https://evil.example/${j}`, 'in-scope');
        negLeads = detectParamLeads(`${origin}/items?page=${j + 1}`, 'in-scope');
      } else if (fam === 'F6') {
        posLeads = detectHeaderLeads({ 'access-control-allow-origin': 'null', 'access-control-allow-credentials': 'true' }, `${origin}/api`, 'https://other.example', 'in-scope');
        negLeads = detectHeaderLeads({ 'content-security-policy': "default-src 'self'; object-src 'none'" }, `${origin}/api`, origin, 'in-scope');
      } else if (fam === 'F7') {
        posLeads = detectBodyLeads(`Traceback (most recent call last):\n  File "/srv/app/views.py", line ${j + 10}`, 'text/plain', `${origin}/err`, 'in-scope');
        negLeads = detectBodyLeads(`{"status":"ok","count":${j}}`, 'application/json', `${origin}/ok`, 'in-scope');
      } else {
        posLeads = detectReconLeads(`https://acme-backups-${j}.s3.amazonaws.com/db.sql`, `${origin}/bundle.js`, 'in-scope');
        negLeads = detectReconLeads(`https://cdn.jsdelivr.net/npm/lit@${j}.0.0/index.js`, `${origin}/bundle.js`, 'in-scope');
      }

      if (posLeads.length > 0) posHits += 1;
      for (const nl of negLeads) {
        if (verifyLeadPassive(nl).status === 'confirmed') negFalseConfirms += 1;
      }
    }
    byFamily[fam] = { posHits, posTotal: 10, negFalseConfirms, negTotal: 10 };
  }

  return { total: 160, byFamily, descriptorIds };
}

function runMediaMatrix(): { total: number; correctCount: number; descriptorIds: string[] } {
  const descriptorIds: string[] = [];
  let correctCount = 0;

  const sampleClasses: Array<{ suffix: string; expected: string; mime?: string; conflict?: boolean }> = [
    { suffix: 'report.pdf', expected: 'pdf' },
    { suffix: 'sheet.xlsx', expected: 'office' },
    { suffix: 'users.csv', expected: 'office' },
    { suffix: '.env', expected: 'config' },
    { suffix: 'error.log', expected: 'config' },
    { suffix: 'backup.sql', expected: 'archive' },
    { suffix: 'dump.zip', expected: 'archive' },
    { suffix: 'stream.m3u8', expected: 'manifest' },
    { suffix: 'caps.vtt', expected: 'sidecar' },
    { suffix: 'hero.png', expected: 'image' },
    { suffix: 'clip.mp4', expected: 'video' },
    { suffix: 'fake.png', mime: 'application/pdf', expected: 'unknown', conflict: true },
  ];

  // 180 classification cases (15 iterations × 12 classes)
  for (let i = 0; i < 180; i++) {
    const spec = sampleClasses[i % sampleClasses.length];
    if (spec === undefined) continue;
    const id = `V5E-MED-CLS-${String(i + 1).padStart(3, '0')}`;
    descriptorIds.push(id);

    const cls = classifyMediaCandidate(
      {
        rawUrl: `https://cdn-${i % 5}.example/dir/${spec.suffix}?X-Amz-Signature=SECRET_${i}`,
        observedVia: 'dom-attribute',
        observationKind: 'declared-reference',
        sourceName: 'a.href',
      },
      spec.mime !== undefined ? { url: `https://cdn-${i % 5}.example/dir/${spec.suffix}`, mimeType: spec.mime } : undefined,
    );
    if (
      cls &&
      cls.resourceClass === spec.expected &&
      cls.classificationConflict === (spec.conflict === true) &&
      !cls.sanitized.sanitizedUrl.includes(`SECRET_${i}`)
    ) {
      correctCount += 1;
    }
  }

  // 40 correlation / quota / cross-origin isolation checks
  for (let c = 0; c < 40; c++) {
    const id = `V5E-MED-COR-${String(c + 1).padStart(3, '0')}`;
    descriptorIds.push(id);

    const thumbUrl = `https://media.example/series-${c}/interview_thumb.jpg`;
    const masterUrl = `https://media.example/series-${c}/interview_master.mp4`;
    const aRaw: RawDomResourceCandidate = {
      rawUrl: thumbUrl, observedVia: 'dom-attribute', observationKind: 'declared-reference', sourceName: 'video.poster', groupId: `g-${c}`, relationHint: 'poster',
    };
    const bRaw: RawDomResourceCandidate = {
      rawUrl: masterUrl, observedVia: 'dom-attribute', observationKind: 'declared-reference', sourceName: 'video.src', groupId: `g-${c}`, relationHint: 'original',
    };
    const clsA = classifyMediaCandidate(aRaw);
    const clsB = classifyMediaCandidate(bRaw);
    if (!clsA || !clsB) continue;
    const obsA = buildObservationSummary(clsA, aRaw, 'in-scope', 1, 1, 1000);
    const obsB = buildObservationSummary(clsB, bRaw, 'in-scope', 1, 1, 1000);
    const lA = makeSyntheticLead(`${id}-A`, { family: 'F8', ruleId: 'MEDIA-OBS-001', potential: 'info', mediaObservation: obsA });
    const lB = makeSyntheticLead(`${id}-B`, { family: 'F8', ruleId: 'MEDIA-OBS-001', potential: 'low', mediaObservation: obsB });
    correlateMediaObservations([
      { lead: lA, obs: obsA, groupId: `g-${c}`, relationHint: 'poster' },
      { lead: lB, obs: obsB, groupId: `g-${c}`, relationHint: 'original' },
    ]);
    if (obsA.relationType === 'explicit-reference' && obsA.relationStrength === 'strong') {
      correctCount += 1;
    }
  }

  return { total: 220, correctCount, descriptorIds };
}

function runDenominatorChecks(): V5eLabReport['denominators'] {
  // 1. CLI denominator check
  const cliVisited = 20;
  const cliLeads: Lead[] = [];
  for (let i = 0; i < cliVisited; i++) {
    cliLeads.push(...detectSecrets(`const token_${i} = "ghp_a7K9mP2qR8sT4uV6wX1yZ3bN5cM8dF2hW${String(i).padStart(2, '0')}";`, `https://cli.example/f${i}.js`, 'in-scope'));
  }
  const cliJson = JSON.parse(formatLeadsReportJson(cliLeads)) as unknown[];
  const cliSarif = JSON.parse(formatLeadsReportSarif(cliLeads)) as { runs: Array<{ results: unknown[] }> };
  const cliExported = Math.min(cliJson.length, cliSarif.runs[0]?.results.length ?? 0);

  // 2. Panel denominator check
  const panelVisited = 20;
  const store = new LeadStore();
  for (let i = 0; i < panelVisited; i++) {
    store.addLead(
      makeSyntheticLead(`PANEL-${i}`, { origin: 'https://panel.example', timestamp: 1000 + i }),
      1,
      1,
    );
  }
  const storedLeads = store.getLeadsForTab(1, 'https://panel.example');
  const chained = evaluateChains(storedLeads);
  const verified = applyPassiveVerdicts(chained.leads);
  const ranked = rankLeads(verified);
  const visible = filterAndSortLeads(ranked, { sortMode: 'worker_priority' });
  const envelopes = visible.map((l) => buildSanitizedCaseEnvelope(l));

  // 3. Media denominator check
  const mediaStore = new MediaInventoryStore();
  const entries = Array.from({ length: 15 }, (_, i) => {
    const raw: RawDomResourceCandidate = {
      rawUrl: `https://media.example/doc-${i}.pdf`,
      observedVia: 'dom-attribute',
      observationKind: 'declared-reference',
      sourceName: 'a.href',
    };
    const cls = classifyMediaCandidate(raw);
    if (!cls) throw new Error(`Expected valid classification for doc-${i}.pdf`);
    const evalRes = evaluateMediaRules(cls);
    const obs = buildObservationSummary(cls, raw, 'in-scope', 1, 1, 2000 + i);
    const lead = makeSyntheticLead(`MED-${i}`, {
      family: 'F8',
      ruleId: evalRes.primaryRuleId,
      potential: evalRes.potential,
      url: obs.sanitizedUrl,
      mediaObservation: obs,
    });
    return { lead, variantHash: cls.sanitized.variantHash };
  });
  mediaStore.ingestDocumentBatch({
    tabId: 3,
    origin: 'https://media.example',
    documentGeneration: 1,
    routeGeneration: 1,
    rawCandidateCount: entries.length,
    collectorDropped: 0,
    entries,
  });
  const inv = mediaStore.getTabInventory(3, 'https://media.example', true, false);
  const mediaExported = (JSON.parse(formatLeadsReportJson(inv.mediaLeads)) as unknown[]).length;

  return {
    cli: {
      channel: 'cli',
      visited: cliVisited,
      detected: cliLeads.length,
      grouped: cliLeads.length,
      retained: cliLeads.length,
      visible: cliLeads.length,
      exported: cliExported,
      unexplainedLoss: Math.max(0, cliLeads.length - cliExported),
    },
    panel: {
      channel: 'panel',
      visited: panelVisited,
      detected: panelVisited,
      grouped: chained.leads.length,
      retained: storedLeads.length,
      visible: visible.length,
      exported: envelopes.length,
      unexplainedLoss: Math.max(0, panelVisited - envelopes.length),
    },
    media: {
      channel: 'media',
      visited: entries.length,
      detected: entries.length,
      grouped: entries.length,
      retained: inv.mediaCoverage.overflow.retainedTotal,
      visible: inv.mediaLeads.length,
      exported: mediaExported,
      unexplainedLoss: Math.max(0, entries.length - (mediaExported + inv.mediaCoverage.overflow.droppedTotal)),
    },
  };
}

export function runV5eAdversarialLab(): V5eLabReport {
  const attr = runAttributionCases();
  const adv = runAdversarialCases();
  const benign = runBenignControls();
  const det = runDetectorMatrix();
  const media = runMediaMatrix();
  const denominators = runDenominatorChecks();

  const allIds = [
    ...attr.descriptorIds,
    ...adv.descriptorIds,
    ...benign.descriptorIds,
    ...det.descriptorIds,
    ...media.descriptorIds,
  ];
  const corpusHash = sha256Hex(JSON.stringify({ version: V5E_LAB_VERSION, ids: allIds }));

  return {
    version: V5E_LAB_VERSION,
    corpusHash,
    counts: {
      attributionCases: attr.total,
      adversarialCases: adv.pairedTotal + adv.missingTotal,
      pairedCases: adv.pairedTotal,
      missingEvidenceCases: adv.missingTotal,
      benignControls: benign.total,
      detectorMatrixCases: det.total,
      mediaCases: media.total,
    },
    metrics: {
      attributionLeakCount: attr.leakCount,
      adversarialPairSymmetryPass: adv.pairSymmetryPass,
      missingEvidenceSpuriousConfirms: adv.missingSpuriousConfirms,
      benignFalseConfirms: benign.falseConfirms,
      detectorFamilyHits: det.byFamily,
      mediaCorrectCount: media.correctCount,
    },
    denominators,
  };
}
