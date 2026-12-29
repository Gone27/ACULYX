import { afterEach, expect, it, vi } from 'vitest';

const detectors = vi.hoisted(() => ({ body: vi.fn(), secret: vi.fn(), endpoint: vi.fn() }));
vi.mock('../src/leads/detectors/f7-body', async importOriginal => ({
  ...await importOriginal<typeof import('../src/leads/detectors/f7-body')>(),
  MAX_BODY_BYTES: 1024, detectBodyLeads: detectors.body,
}));
vi.mock('../src/leads/detectors/f1-secrets', () => ({ detectSecrets: detectors.secret }));
vi.mock('../src/leads/detectors/f2-endpoints', () => ({ detectEndpoints: detectors.endpoint }));

type Request = { request: { url: string }; response: { content: { mimeType: string } };
  getContent: (cb: (body: string, encoding: string) => void) => void };

afterEach(() => { vi.unstubAllGlobals(); vi.resetModules(); vi.clearAllMocks(); });

it('gates the actual panel listener before reads, before lead IPC and before rendering', async () => {
  let onRequest!: (request: Request) => void;
  let onRefresh!: (event?: unknown) => void;
  let onNavigate!: () => void;
  let onDisconnect!: () => void;
  let onClear!: () => void;
  const clearButton = { addEventListener: (_type: string, fn: typeof onClear) => { onClear = fn; } };
  let overrides: Record<string, unknown> = { pageCaptureAllowed: false };
  let submissionAllowed = false;
  const status = { dataset: {}, textContent: '' };
  const append = vi.fn();
  const tbody = { appendChild: append, replaceChildren: vi.fn() };
  const createElement = vi.fn(() => ({ appendChild: vi.fn() }));
  vi.stubGlobal('document', { hidden: false, addEventListener: vi.fn(), createElement,
    getElementById: (id: string) => id === 'leads-tbody' ? tbody : id === 'capture-status' ? status :
      id === 'btn-clear' ? clearButton : null });
  vi.stubGlobal('window', { setInterval: vi.fn(), addEventListener: vi.fn() });
  const url = 'https://app.example/api';
  const localLead = { title: 'panel fixture', url, evidence: { location: url, preview: 'masked',
    sanitizedExcerpt: 'excerpt-marker', context: 'context-marker', extractedNames: ['name-marker'] }, potential: 'low' };
  detectors.body.mockImplementation(() => [{ ...localLead, evidence: { ...localLead.evidence } }]);
  detectors.secret.mockReturnValue([]);
  detectors.endpoint.mockReturnValue([]);
  const stamp = 'a'.repeat(64);
  const sendMessage = vi.fn((msg: { type: string; leads?: unknown[] }) => {
    if (msg.type === 'GET_DEVTOOLS_POLICY_SNAPSHOT') return Promise.resolve({
      type: 'GET_DEVTOOLS_POLICY_SNAPSHOT_RESPONSE', denied: false, snapshot: {
      stamp, tabId: 1, pageCaptureAllowed: true, monitoringMode: 'all-sites',
      tabOrigin: 'https://app.example', isRestricted: false, isIncognito: false,
      settingsRevision: stamp, permissionRevision: stamp, profileRevision: stamp,
      policyRevision: 0, navigationGeneration: 1, grantedOrigins: [], scopeRules: [],
      broadGrantActive: true, profileStatus: 'profile-not-configured', ...overrides,
    } });
    if (msg.type === 'VALIDATE_DEVTOOLS_SUBMISSION') return Promise.resolve(submissionAllowed
      ? { type: 'DEVTOOLS_SUBMISSION_READY', stamp } : { denied: true });
    return Promise.resolve({ type: 'DEVTOOLS_ACCEPTED', stamp, leads: msg.leads });
  });
  vi.stubGlobal('chrome', {
    devtools: { inspectedWindow: { tabId: 1 }, network: {
      onRequestFinished: { addListener: (fn: typeof onRequest) => { onRequest = fn; } },
      onNavigated: { addListener: (fn: typeof onNavigate) => { onNavigate = fn; } },
    } },
    runtime: { sendMessage, connect: () => ({ onMessage: { addListener: (fn: typeof onRefresh) => { onRefresh = fn; } },
      onDisconnect: { addListener: (fn: typeof onDisconnect) => { onDisconnect = fn; } } }) },
  });
  await import('../src/devtools/panel');
  let deliver!: (content: string, encoding: string) => void;
  const getContent = vi.fn((fn: typeof deliver) => { deliver = fn; });
  const request = { request: { url }, response: { content: { mimeType: 'application/json' } }, getContent };
  const leadMessages = () => sendMessage.mock.calls.filter(([msg]) => msg.type === 'DEVTOOLS_LEADS_COLLECTED');

  function assertDenied(resource: string): void {
    onRequest({ ...request, request: { url: resource } });
    expect(getContent).not.toHaveBeenCalled();
    for (const detector of Object.values(detectors)) expect(detector).not.toHaveBeenCalled();
    expect(createElement).not.toHaveBeenCalled();
    expect(leadMessages()).toHaveLength(0);
    expect(status.textContent).not.toContain(resource);
  }
  const thirdParty = 'https://cdn.example/resource';
  const scoped = { profileStatus: 'profile-valid', scopeRules: [{ pattern: 'app.example', type: 'include' }] };
  const perSite = { ...scoped, broadGrantActive: false, monitoringMode: 'per-site', grantedOrigins: ['https://app.example'] };
  const denied: [string, Record<string, unknown>][] = [
    [url, { pageCaptureAllowed: false }],
    [url, { isIncognito: true }],
    [url, { monitoringMode: 'off' }],
    [url, { tabId: 2 }],
    [url, { stamp: '' }],
    [url, { pageCaptureAllowed: 'true' }],
    [url, { isIncognito: undefined }],
    [url, { navigationGeneration: -1 }],
    [url, { permissionRevision: 'bad' }],
    [url, { ...perSite, tabOrigin: 'https://other.example' }],
    [url, { ...scoped, scopeRules: [...scoped.scopeRules, { pattern: 'app.example', type: 'typo' }] }],
    [url, { broadGrantActive: false }],
    [url, { profileStatus: 'profile-unresolved' }],
    [url, { ...perSite, grantedOrigins: [] }],
    [thirdParty, { ...perSite, scopeRules: [{ pattern: '*.example', type: 'include' }] }],
    [thirdParty, scoped],
    [thirdParty, { ...scoped, scopeRules: [...scoped.scopeRules, { pattern: 'cdn.example', type: 'exclude' }] }],
    ['https://addons.mozilla.org/item', {}],
  ];
  assertDenied(url); // Initial worker response is still pending.
  for (const [resource, policy] of denied) {
    overrides = policy;
    onRefresh();
    await Promise.resolve();
    assertDenied(resource);
  }
  overrides = {};
  onRefresh();
  await Promise.resolve();
  for (const mimeType of ['', 'application/octet-stream', 'image/svg+xml', 'application/context']) {
    onRequest({ ...request, response: { content: { mimeType } } });
  }
  expect(getContent).not.toHaveBeenCalled();
  onRequest(request);
  expect(getContent).toHaveBeenCalledOnce();
  onNavigate();
  deliver('stale after navigation', '');
  await Promise.resolve();
  for (const detector of Object.values(detectors)) expect(detector).not.toHaveBeenCalled();
  expect(leadMessages()).toHaveLength(0);
  expect(append).not.toHaveBeenCalled();

  onRequest(request);
  deliver('review locally', '');
  await vi.waitFor(() => expect(status.textContent).toContain('Discarded after read: 2'));
  const preflight = sendMessage.mock.calls.find(([msg]) => msg.type === 'VALIDATE_DEVTOOLS_SUBMISSION');
  expect(preflight?.[0]).not.toHaveProperty('leads');
  expect(leadMessages()).toHaveLength(0);
  expect(append).not.toHaveBeenCalled();

  expect(detectors.body).toHaveBeenCalledWith('review locally', 'application/json', url, 'unknown');
  overrides = perSite;
  onRefresh();
  await Promise.resolve();
  submissionAllowed = true;
  onRequest(request);
  deliver('review locally', '');
  await vi.waitFor(() => expect(append).toHaveBeenCalledOnce());
  expect(leadMessages()).toHaveLength(1);
  expect(JSON.stringify(leadMessages())).not.toContain('-marker');
  expect(detectors.body).toHaveBeenLastCalledWith('review locally', 'application/json', url, 'in-scope');
  tbody.replaceChildren.mockClear();
  onRefresh({ navigatingTab: 2 });
  expect(tbody.replaceChildren).not.toHaveBeenCalled();

  onRequest(request);
  onClear();
  vi.clearAllMocks();
  deliver('arrived after clear', '');
  await Promise.resolve();
  expect(detectors.body).not.toHaveBeenCalled();
  expect(leadMessages()).toHaveLength(0);
  expect(append).not.toHaveBeenCalled();

  onRequest(request);
  deliver('é'.repeat(1024), '');
  deliver('duplicate callback', '');
  await vi.waitFor(() => expect(append).toHaveBeenCalledOnce());
  expect(detectors.body).toHaveBeenCalledExactlyOnceWith('é'.repeat(512), 'application/json', url, 'in-scope');
  expect(leadMessages()).toHaveLength(1);
  tbody.replaceChildren.mockClear();
  onRequest(request);
  onDisconnect();
  expect(tbody.replaceChildren).toHaveBeenCalledOnce();
  vi.clearAllMocks();
  deliver('callback from old worker', '');
  await Promise.resolve();
  assertDenied(url);
});
