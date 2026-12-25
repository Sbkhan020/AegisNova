// Pure helpers shared by the UI and unit tests (no DOM, no fetch).
export type TrendPoint = { label: string; count: number; high: number };

const SENSITIVE_KEY = /password|secret|token|api[_-]?key|private|credential/i;

export function redact(value: any): any {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, SENSITIVE_KEY.test(k) ? '[redacted]' : redact(v)]),
    );
  return value;
}

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY.test(key);
}

export function prettyLabel(key: string): string {
  return key.replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

/**
 * Normalise count maps/lists from the API. Handles the real dashboard
 * shapes: by_type = {url: 3} and recent_by_type = {url: [scan, ...]}
 * (array values count by length). The backend's `phishing` key is an
 * alias of `email`, so it is dropped when `email` is also present to
 * avoid double-counting.
 */
export function normalizeCounts(input: any): { label: string; count: number }[] {
  if (!input) return [];
  const toCount = (v: any): number =>
    Array.isArray(v) ? v.length : Number(v?.count ?? v?.total ?? v?.value ?? v);
  let rows: { label: string; count: number }[];
  if (Array.isArray(input)) {
    rows = input.map((x: any) => ({
      label: String(x?.type ?? x?.name ?? x?.label ?? 'Unknown'),
      count: toCount(x),
    }));
  } else if (typeof input === 'object') {
    const keys = Object.keys(input);
    rows = Object.entries(input)
      .filter(([label]) => !(label === 'phishing' && keys.includes('email')))
      .map(([label, count]) => ({ label, count: toCount(count) }));
  } else return [];
  return rows.filter((r) => Number.isFinite(r.count) && r.count >= 0);
}

export function normalizeTrend(input: any): TrendPoint[] | null {
  if (!input) return null;
  const point = (label: any, count: any, high: any): TrendPoint => ({
    label: String(label ?? ''),
    count: Number(count) || 0,
    high: Number(high) || 0,
  });
  if (Array.isArray(input)) {
    if (!input.length) return null;
    return input.slice(-30).map((x: any) => {
      if (typeof x === 'number') return point('', x, 0);
      const raw = String(x?.date ?? x?.label ?? x?.day ?? '');
      const d = raw ? new Date(raw) : null;
      const label =
        d && !Number.isNaN(d.getTime())
          ? d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
          : raw;
      return point(label, x?.count ?? x?.scans ?? x?.total ?? x?.value, x?.high_risk ?? x?.high);
    });
  }
  if (typeof input === 'object') {
    const entries = Object.entries(input);
    if (!entries.length) return null;
    return entries
      .slice(-30)
      .map(([k, v]: any) =>
        point(k, typeof v === 'object' && v !== null ? (v?.count ?? v?.scans ?? v?.total) : v,
          typeof v === 'object' && v !== null ? (v?.high_risk ?? v?.high) : 0),
      );
  }
  return null;
}

export function normalizeLearningDone(d: any): string[] {
  if (!d) return [];
  const fromList = (list: any) =>
    Array.isArray(list)
      ? list
          .map((x: any) =>
            typeof x === 'string'
              ? x
              : x?.completed || x?.done || x?.status === 'completed'
                ? String(x?.lesson_slug ?? x?.lesson_id ?? x?.id ?? x?.slug ?? '')
                : '',
          )
          .filter(Boolean)
      : [];
  if (Array.isArray(d)) return fromList(d);
  const direct = fromList(d.completed ?? d.done ?? d.completed_lessons);
  if (direct.length) return direct;
  const nested = fromList(d.lessons ?? d.items ?? d.progress);
  if (nested.length) return nested;
  if (d.progress && typeof d.progress === 'object')
    return Object.entries(d.progress)
      .filter(([, v]: any) => v === true || v?.completed || v?.done || v?.status === 'completed')
      .map(([k]) => k);
  return [];
}

/** CSS class for a risk/verdict word; unknown words stay neutral. */
export function riskClass(word: unknown): string {
  const w = String(word ?? '').toLowerCase();
  if (w.includes('high') || w.includes('malicious')) return 'high';
  if (w.includes('medium') || w.includes('suspicious') || w.includes('unknown')) return 'medium';
  return '';
}

/** Format epoch seconds (JWT iat/exp) or an ISO string; '—' if invalid. */
export function formatWhen(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  const d = typeof value === 'number' ? new Date(value * 1000) : new Date(String(value));
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}
