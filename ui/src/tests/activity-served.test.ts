import { describe, it, expect } from 'vitest';
import { formatServedModels } from '../utils/activity';
import type { ServedModel } from '../api/types';

describe('formatServedModels (item 95 — routing group + what answered)', () => {
  it('one endpoint served the session: GROUP → model (endpoint) × calls', () => {
    const served: ServedModel[] = [
      { model: 'opencode_go/deepseek-v4.1-flash', endpoint: 'opencode-go', calls: 5 },
    ];
    const lines = formatServedModels(served, ['opencode-go']);
    expect(lines).toHaveLength(1);
    expect(lines[0].text).toBe('OPENCODE-GO → opencode_go/deepseek-v4.1-flash (opencode-go) × 5');
    expect(lines[0].group).toBe('OPENCODE-GO');
    expect(lines[0].model).toBe('opencode_go/deepseek-v4.1-flash');
    expect(lines[0].endpoint).toBe('opencode-go');
    expect(lines[0].calls).toBe(5);
  });

  it('more than one endpoint served the session: one line per endpoint', () => {
    const served: ServedModel[] = [
      { model: 'opencode_go/deepseek-v4.1-flash', endpoint: 'opencode-go', calls: 3 },
      { model: 'anthropic/claude-x', endpoint: 'fallback-gw', calls: 1 },
    ];
    const lines = formatServedModels(served, ['opencode-go']);
    expect(lines).toHaveLength(2);
    expect(lines[0].text).toBe('OPENCODE-GO → opencode_go/deepseek-v4.1-flash (opencode-go) × 3');
    expect(lines[1].text).toBe('OPENCODE-GO → anthropic/claude-x (fallback-gw) × 1');
  });

  it('served absent: group only (no gateway call recorded)', () => {
    const lines = formatServedModels(undefined, ['opencode-go']);
    expect(lines).toHaveLength(1);
    expect(lines[0].text).toBe('OPENCODE-GO');
    expect(lines[0].model).toBeUndefined();
    expect(lines[0].endpoint).toBeUndefined();

    // Nothing known at all → no lines.
    expect(formatServedModels(undefined, undefined)).toHaveLength(0);
    expect(formatServedModels([], [])).toHaveLength(0);
  });
});
