import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {
  S3_ALLOWED_SINKS,
  S3_ALLOWED_SOURCE_CATEGORIES,
  S3_ALLOWED_EVENT_TYPES,
} from '../../src/shared/messaging';
import {
  ALLOWED_SINKS,
  ALLOWED_SOURCE_CATEGORIES,
  ALLOWED_EVENT_TYPES,
  MEDIA_DATA_ATTR_TOKENS_S2,
  MEDIA_ALLOWED_LINK_RELS_S2,
  MEDIA_ALLOWED_LINK_AS_S2,
  MEDIA_ALLOWED_META_NAMES_S2,
  MEDIA_REPRESENTATION_FLAGS_S2,
  MEDIA_HOSTED_DOC_HOSTS_S2,
} from '../../src/content/dom-collector';
import {
  MEDIA_DATA_ATTR_TOKENS,
  MEDIA_ALLOWED_LINK_RELS,
  MEDIA_ALLOWED_LINK_AS,
  MEDIA_ALLOWED_META_NAMES,
  MEDIA_REPRESENTATION_FLAGS,
  MEDIA_HOSTED_DOC_HOSTS,
} from '../../src/leads/media-contracts';

const PROJECT_ROOT = path.resolve(__dirname, '../..');
const REQUIRE_ARTIFACTS = process.env['TEST_ARTIFACTS'] === '1';

describe('P0 Content Script Standalone Packaging & Classic Syntax', () => {
  it('keeps dom-collector S3 and S2 allowed sets strictly synchronized with messaging & media-contracts definitions', () => {
    expect(Array.from(ALLOWED_SINKS).sort()).toEqual(Array.from(S3_ALLOWED_SINKS).sort());
    expect(Array.from(ALLOWED_SOURCE_CATEGORIES).sort()).toEqual(Array.from(S3_ALLOWED_SOURCE_CATEGORIES).sort());
    expect(Array.from(ALLOWED_EVENT_TYPES).sort()).toEqual(Array.from(S3_ALLOWED_EVENT_TYPES).sort());
    expect(Array.from(MEDIA_DATA_ATTR_TOKENS_S2).sort()).toEqual(Array.from(MEDIA_DATA_ATTR_TOKENS).sort());
    expect(Array.from(MEDIA_ALLOWED_LINK_RELS_S2).sort()).toEqual(Array.from(MEDIA_ALLOWED_LINK_RELS).sort());
    expect(Array.from(MEDIA_ALLOWED_LINK_AS_S2).sort()).toEqual(Array.from(MEDIA_ALLOWED_LINK_AS).sort());
    expect(Array.from(MEDIA_ALLOWED_META_NAMES_S2).sort()).toEqual(Array.from(MEDIA_ALLOWED_META_NAMES).sort());
    expect(Array.from(MEDIA_REPRESENTATION_FLAGS_S2).sort()).toEqual(Array.from(MEDIA_REPRESENTATION_FLAGS).sort());
    expect(Array.from(MEDIA_HOSTED_DOC_HOSTS_S2).sort()).toEqual(Array.from(MEDIA_HOSTED_DOC_HOSTS).sort());
  });

  const artifactPaths = [
    { target: 'Chrome dist', file: path.join(PROJECT_ROOT, 'dist/content/dom-collector.js') },
    { target: 'Chrome dist main-world', file: path.join(PROJECT_ROOT, 'dist/content/main-world-hooks.js') },
    { target: 'Firefox dist', file: path.join(PROJECT_ROOT, 'dist-firefox/content/dom-collector.js') },
    { target: 'Firefox dist main-world', file: path.join(PROJECT_ROOT, 'dist-firefox/content/main-world-hooks.js') },
    { target: 'Hunter dist', file: path.join(PROJECT_ROOT, 'dist-hunter/content/dom-collector.js') },
    { target: 'Hunter dist main-world', file: path.join(PROJECT_ROOT, 'dist-hunter/content/main-world-hooks.js') },
  ];

  for (const { target, file } of artifactPaths) {
    it(`guarantees ${target} (${path.basename(file)}) contains zero module import/export statements`, (ctx) => {
      if (!fs.existsSync(file)) {
        if (REQUIRE_ARTIFACTS) {
          throw new Error(`Artifact ${file} does not exist. Run build before running this test.`);
        }
        ctx.skip();
        return;
      }
      const code = fs.readFileSync(file, 'utf8');

      // Must not contain ES module import statement
      const importMatch = code.match(/^\s*import\s+.*$/m);
      expect(
        importMatch,
        `Found ES module import in ${target} (${file}): "${importMatch?.[0]}". Injected content scripts must be standalone classic scripts.`
      ).toBeNull();

      // Must not contain ES module export statement
      const exportMatch = code.match(/^\s*export\s+.*$/m);
      expect(
        exportMatch,
        `Found ES module export in ${target} (${file}): "${exportMatch?.[0]}". Injected content scripts must be standalone classic scripts.`
      ).toBeNull();
    });

    it(`executes ${target} (${path.basename(file)}) cleanly as a classic script without SyntaxError`, (ctx) => {
      if (!fs.existsSync(file)) {
        if (REQUIRE_ARTIFACTS) {
          throw new Error(`Artifact ${file} does not exist.`);
        }
        ctx.skip();
        return;
      }
      const code = fs.readFileSync(file, 'utf8');

      // Create a mock browser DOM/Window sandbox
      const sandbox: Record<string, unknown> = {
        console: { log: () => {}, warn: () => {}, error: () => {}, debug: () => {}, info: () => {} },
        document: {
          querySelectorAll: () => [],
          addEventListener: () => {},
          removeEventListener: () => {},
          createElement: () => ({ setAttribute: () => {}, appendChild: () => {} }),
          head: { appendChild: () => {} },
          documentElement: {},
        },
        window: {
          addEventListener: () => {},
          removeEventListener: () => {},
        },
        chrome: {
          runtime: {
            sendMessage: () => Promise.resolve(),
            onMessage: { addListener: () => {} },
          },
        },
        location: { href: 'https://example.com/test', origin: 'https://example.com' },
        Set,
        Map,
        Array,
        Object,
        String,
        Number,
        Boolean,
        RegExp,
        Date,
        Math,
      };
      (sandbox.window as Record<string, unknown>).window = sandbox.window;
      (sandbox.window as Record<string, unknown>).document = sandbox.document;

      // Running as a classic script should NOT throw SyntaxError (e.g. Cannot use import statement outside a module)
      expect(() => {
        vm.runInNewContext(code, sandbox, { filename: path.basename(file) });
      }).not.toThrow();
    });
  }

  it('keeps main-world window.eval hook as a strict pass-through taint observer (AMO audit check)', () => {
    const srcPath = path.join(PROJECT_ROOT, 'src/content/main-world-hooks.ts');
    const src = fs.readFileSync(srcPath, 'utf8');

    // Constrained pass-through contract: saves original window.eval, checks taint on code,
    // and delegates exclusively to origEval without evaluating extension-supplied scripts.
    expect(src).toContain('const origEval = window.eval;');
    expect(src).toContain("checkTaint(code, 'window.eval');");
    expect(src).toContain('return origEval.call(this, code);');

    const distFirefoxPath = path.join(PROJECT_ROOT, 'dist-firefox/content/main-world-hooks.js');
    if (fs.existsSync(distFirefoxPath)) {
      const code = fs.readFileSync(distFirefoxPath, 'utf8');
      let evalCalls = 0;
      const recordedArgs: unknown[] = [];
      const dispatchedEvents: Array<{ type: string; detail: unknown }> = [];
      const mockWindow: Record<string, unknown> = {
        eval: (arg: unknown) => {
          evalCalls += 1;
          recordedArgs.push(arg);
          return 'passthru-result';
        },
        setTimeout: () => 1,
        name: '',
        location: { search: '?q=probe1234', hash: '' },
        document: { referrer: '' },
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: (ev: { type: string; detail: unknown }) => {
          dispatchedEvents.push(ev);
          return true;
        },
      };
      mockWindow.window = mockWindow;

      const sandbox: Record<string, unknown> = {
        window: mockWindow,
        document: { referrer: '', cookie: '', createElement: () => ({}) },
        location: mockWindow.location,
        CustomEvent: class {
          type: string;
          detail: unknown;
          constructor(type: string, init?: { detail?: unknown }) {
            this.type = type;
            this.detail = init?.detail;
          }
        },
        Element: class {},
        Object,
        Function,
        String,
        Number,
        Boolean,
        Array,
        Set,
        Map,
        RegExp,
        URLSearchParams,
        decodeURIComponent,
        parseInt,
      };
      sandbox.globalThis = sandbox;
      sandbox.window = mockWindow;

      vm.runInNewContext(code, sandbox, { filename: 'main-world-hooks.js' });
      // Installing the hook itself must never invoke eval()
      expect(evalCalls).toBe(0);

      // Calling the wrapped eval passes through cleanly to origEval
      const wrappedEval = mockWindow.eval as (arg: unknown) => unknown;
      const out = wrappedEval('probe1234');
      expect(out).toBe('passthru-result');
      expect(evalCalls).toBe(1);
      expect(recordedArgs).toEqual(['probe1234']);
    }
  });
});
