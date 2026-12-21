import type { CapturedRequest, ScanPage } from '../types/api';

export const REQUEST_PAGE_SIZES = [25, 50, 100] as const;
export const DEFAULT_REQUEST_PAGE_SIZE = 25;

export const RESOURCE_TYPE_OPTIONS = [
  'document',
  'stylesheet',
  'image',
  'media',
  'font',
  'script',
  'xhr',
  'fetch',
  'eventsource',
  'websocket',
  'manifest',
  'prefetch',
  'other',
] as const;

export type RequestStatusTone =
  | 'ok'
  | 'redirect'
  | 'client'
  | 'server'
  | 'blocked'
  | 'failed'
  | 'pending';

export function requestStatusLabel(request: CapturedRequest): string {
  if (request.blocked) {
    return 'Blocked';
  }
  if (request.failed) {
    return 'Failed';
  }
  if (request.status_code !== null) {
    return String(request.status_code);
  }
  return 'Unfinished';
}

export function requestStatusDetail(request: CapturedRequest): string | null {
  const text = request.failure_text?.trim();
  return text !== undefined && text.length > 0 ? text : null;
}

export function requestStatusTone(request: CapturedRequest): RequestStatusTone {
  if (request.blocked) {
    return 'blocked';
  }
  if (request.failed) {
    return 'failed';
  }
  if (request.status_code === null) {
    return 'pending';
  }
  if (request.status_code >= 500) {
    return 'server';
  }
  if (request.status_code >= 400) {
    return 'client';
  }
  if (request.status_code >= 300) {
    return 'redirect';
  }
  if (request.status_code >= 200) {
    return 'ok';
  }
  return 'pending';
}

export function requestPageTitle(request: CapturedRequest): string {
  const title = request.page_title?.trim();
  return title !== undefined && title.length > 0 ? title : request.page_url;
}

export function pageOptionLabel(page: ScanPage): string {
  const title = page.title?.trim();
  const label = title !== undefined && title.length > 0 ? title : page.url;
  return `${label} (#${page.id})`;
}

export function formatRequestMs(value: number | null): string {
  if (value === null || !Number.isFinite(value)) {
    return '—';
  }
  const safeValue = Math.max(0, value);
  if (safeValue < 1000) {
    return `${Math.round(safeValue)} ms`;
  }
  return `${(safeValue / 1000).toFixed(2)} s`;
}

export function formatRequestBytes(value: number | null): string {
  if (value === null || !Number.isFinite(value)) {
    return '—';
  }
  const bytes = Math.max(0, value);
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export interface RequestPageSummary {
  page: number;
  pageCount: number;
  firstItem: number;
  lastItem: number;
  hasPrevious: boolean;
  hasNext: boolean;
}

export function summarizeRequestPage(
  total: number,
  limit: number,
  offset: number,
  itemCount: number,
): RequestPageSummary {
  const safeLimit = Math.max(1, limit);
  const safeTotal = Math.max(0, total);
  const safeOffset = Math.max(0, offset);
  const safeCount = Math.max(0, itemCount);
  const page = Math.floor(safeOffset / safeLimit) + 1;
  const pageCount = Math.max(1, Math.ceil(safeTotal / safeLimit));
  const firstItem = safeTotal === 0 || safeCount === 0 ? 0 : safeOffset + 1;
  const lastItem =
    safeTotal === 0 || safeCount === 0 ? 0 : Math.min(safeTotal, safeOffset + safeCount);
  return {
    page,
    pageCount,
    firstItem,
    lastItem,
    hasPrevious: safeOffset > 0,
    hasNext: safeOffset + safeCount < safeTotal,
  };
}
