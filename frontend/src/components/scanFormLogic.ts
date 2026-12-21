import type { ScanRequest } from '../types/api';

export const SCAN_LIMITS = {
  minPages: 1,
  maxPages: 50,
  defaultMaxPages: 20,
  minDepth: 0,
  maxDepth: 3,
  defaultMaxDepth: 2,
} as const;

export interface ScanFormValues {
  url: string;
  maxPages: string;
  maxDepth: string;
}

export type ScanFormErrors = Partial<Record<keyof ScanFormValues, string>>;

export type ScanFormValidation =
  | { ok: true; request: ScanRequest; errors: ScanFormErrors }
  | { ok: false; request: null; errors: ScanFormErrors };

function parseIntegerField(raw: string, label: string): { value: number | null; error?: string } {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return { value: null, error: `${label} must be a whole number.` };
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value)) {
    return { value: null, error: `${label} is too large.` };
  }
  return { value };
}

export function validateScanForm(values: ScanFormValues): ScanFormValidation {
  const errors: ScanFormErrors = {};

  const url = values.url.trim();
  if (url.length === 0) {
    errors.url = 'Enter a URL to scan.';
  }

  const pages = parseIntegerField(values.maxPages, 'Max pages');
  if (pages.value === null) {
    errors.maxPages = pages.error ?? 'Max pages must be a whole number.';
  }

  const depth = parseIntegerField(values.maxDepth, 'Max depth');
  if (depth.value === null) {
    errors.maxDepth = depth.error ?? 'Max depth must be a whole number.';
  }

  if (errors.url !== undefined || pages.value === null || depth.value === null) {
    return { ok: false, request: null, errors };
  }

  return {
    ok: true,
    request: {
      url,
      max_pages: pages.value,
      max_depth: depth.value,
    },
    errors,
  };
}

export function defaultScanFormValues(): ScanFormValues {
  return {
    url: '',
    maxPages: String(SCAN_LIMITS.defaultMaxPages),
    maxDepth: String(SCAN_LIMITS.defaultMaxDepth),
  };
}
