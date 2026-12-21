import { apiFetch } from './client';
import type { ScanPagesResponse } from '../types/api';

export interface PagesQuery {
  limit?: number;
  offset?: number;
}

export function getScanPages(
  scanId: string,
  query: PagesQuery = {},
  signal?: AbortSignal,
): Promise<ScanPagesResponse> {
  const params = new URLSearchParams();
  if (query.limit !== undefined) {
    params.set('limit', String(query.limit));
  }
  if (query.offset !== undefined) {
    params.set('offset', String(query.offset));
  }
  const search = params.toString();
  const suffix = search.length > 0 ? `?${search}` : '';
  return apiFetch<ScanPagesResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/pages${suffix}`,
    { signal },
  );
}
