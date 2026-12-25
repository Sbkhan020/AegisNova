// Real unit tests for the pure UI helpers, run with Node's built-in test
// runner (see the "test" script in package.json — tsc compiles to
// .test-dist/ first, so no extra test dependency is needed).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  normalizeCounts,
  normalizeTrend,
  normalizeLearningDone,
  redact,
  riskClass,
  formatWhen,
  prettyLabel,
} from './lib.js';

test('normalizeCounts handles by_type count maps', () => {
  assert.deepEqual(normalizeCounts({ url: 3, email: 1 }), [
    { label: 'url', count: 3 },
    { label: 'email', count: 1 },
  ]);
});

test('normalizeCounts counts recent_by_type scan arrays by length', () => {
  // Real GET /api/dashboard shape: values are lists of recent scans,
  // and `phishing` duplicates `email` (must not double-count).
  const rows = normalizeCounts({
    phishing: [{ id: 1 }, { id: 2 }],
    email: [{ id: 1 }, { id: 2 }],
    url: [{ id: 3 }],
    file: [],
    network: [],
  });
  assert.deepEqual(rows, [
    { label: 'email', count: 2 },
    { label: 'url', count: 1 },
    { label: 'file', count: 0 },
    { label: 'network', count: 0 },
  ]);
});

test('normalizeCounts tolerates junk', () => {
  assert.deepEqual(normalizeCounts(null), []);
  assert.deepEqual(normalizeCounts('nope'), []);
  assert.deepEqual(normalizeCounts([{ type: 'url', count: 'x' }]), []);
});

test('normalizeTrend maps trends_14d rows', () => {
  const pts = normalizeTrend([
    { date: '2026-12-24', scans: 2, high_risk: 1 },
    { date: '2026-12-25', scans: 0, high_risk: 0 },
  ]);
  assert.equal(pts?.length, 2);
  assert.equal(pts?.[0].count, 2);
  assert.equal(pts?.[0].high, 1);
  assert.equal(normalizeTrend([]), null);
  assert.equal(normalizeTrend(undefined), null);
});

test('normalizeLearningDone reads the server progress shape', () => {
  assert.deepEqual(
    normalizeLearningDone({
      progress: [
        { lesson_slug: 'phishing', completed: true, score: 100 },
        { lesson_slug: 'url', completed: false, score: null },
      ],
      completed_count: 1,
    }),
    ['phishing'],
  );
});

test('redact hides secret-looking keys at any depth', () => {
  assert.deepEqual(redact({ api_key: 'x', nested: { password: 'y', ok: 1 } }), {
    api_key: '[redacted]',
    nested: { password: '[redacted]', ok: 1 },
  });
});

test('riskClass maps verdict words', () => {
  assert.equal(riskClass('HIGH'), 'high');
  assert.equal(riskClass('malicious'), 'high');
  assert.equal(riskClass('MEDIUM'), 'medium');
  assert.equal(riskClass('LOW'), '');
  assert.equal(riskClass(undefined), '');
});

test('formatWhen handles JWT epoch seconds and junk', () => {
  assert.notEqual(formatWhen(1766707200), '—');
  assert.equal(formatWhen(null), '—');
  assert.equal(formatWhen('not-a-date'), '—');
});

test('prettyLabel humanises keys', () => {
  assert.equal(prettyLabel('failed_logins_24h'), 'Failed Logins 24h');
});

test('brand tokens are #05080F background and #00FF88 accent', () => {
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  assert.match(css, /--bg:#05080F/);
  assert.match(css, /--accent:#00FF88/);
});
