/** Privacy-minimized structural comparison for researcher-provided response samples; never emits values. */
export interface StructuralDiff { equal: boolean; addedPaths: string[]; removedPaths: string[]; changedPaths: string[]; truncated: boolean; }
const MAX_DEPTH = 8;
const MAX_NODES = 2000;
const MAX_PATHS = 100;
const SENSITIVE_KEY = /(?:pass(?:word)?|secret|token|cookie|authorization|email|phone|ssn|address|csrf|session)/i;

function canonical(value: unknown, path: string, leaves: Map<string, string>, budget: { nodes: number }, depth: number): void {
  if (budget.nodes++ >= MAX_NODES || depth > MAX_DEPTH) return;
  if (value === null) { leaves.set(path, 'null'); return; }
  if (Array.isArray(value)) {
    leaves.set(path, `array:${value.length}`);
    value.slice(0, 100).forEach((entry, index) => canonical(entry, `${path}[${index}]`, leaves, budget, depth + 1));
    return;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b));
    if (!entries.length) leaves.set(path, 'object');
    for (const [key, child] of entries.slice(0, 200)) {
      const childPath = `${path}.${key}`;
      if (SENSITIVE_KEY.test(key)) { leaves.set(childPath, 'redacted'); continue; }
      canonical(child, childPath, leaves, budget, depth + 1);
    }
    return;
  }
  const kind = typeof value;
  if (kind === 'string') leaves.set(path, `string:${(value as string).length}`);
  else if (kind === 'number') leaves.set(path, Number.isFinite(value) ? 'number' : 'number:nonfinite');
  else leaves.set(path, kind);
}

export function compareResponseStructure(a: unknown, b: unknown): StructuralDiff {
  const left = new Map<string, string>();
  const right = new Map<string, string>();
  const leftBudget = { nodes: 0 };
  const rightBudget = { nodes: 0 };
  canonical(a, '$', left, leftBudget, 0);
  canonical(b, '$', right, rightBudget, 0);
  const added = [...right.keys()].filter(path => !left.has(path)).sort();
  const removed = [...left.keys()].filter(path => !right.has(path)).sort();
  const changed = [...right.keys()].filter(path => left.has(path) && left.get(path) !== right.get(path)).sort();
  const all = [...added.map(p => `+ ${p}`), ...removed.map(p => `- ${p}`), ...changed.map(p => `~ ${p}`)].sort();
  const truncated = all.length > MAX_PATHS || leftBudget.nodes >= MAX_NODES || rightBudget.nodes >= MAX_NODES;
  const kept = all.slice(0, MAX_PATHS);
  return {
    equal: added.length === 0 && removed.length === 0 && changed.length === 0 && !truncated,
    addedPaths: kept.filter(p => p.startsWith('+ ')).map(p => p.slice(2)),
    removedPaths: kept.filter(p => p.startsWith('- ')).map(p => p.slice(2)),
    changedPaths: kept.filter(p => p.startsWith('~ ')).map(p => p.slice(2)),
    truncated,
  };
}
