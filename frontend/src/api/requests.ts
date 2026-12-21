import { apiFetch } from './client';
import type { ScanRequestsResponse } from '../types/api';

export interface RequestsQuery {
  limit?: number;
  offset?: number;
  domain?: string;
  resourceType?: string;
  statusCode?: number;
  pageId?: number;
}

export function getScanRequests(
  scanId: string,
  query: RequestsQuery = {},
  signal?: AbortSignal,
): Promise<ScanRequestsResponse> {
  const params = new URLSearchParams();
  if (query.limit !== undefined) {
    params.set('limit', String(query.limit));
  }
  if (query.offset !== undefined) {
    params.set('offset', String(query.offset));
  }
  if (query.domain !== undefined && query.domain.trim().length > 0) {
    params.set('domain', query.domain.trim());
  }
  if (query.resourceType !== undefined && query.resourceType.length > 0) {
    params.set('resource_type', query.resourceType);
  }
  if (query.statusCode !== undefined) {
    params.set('status_code', String(query.statusCode));
  }
  if (query.pageId !== undefined) {
    params.set('page_id', String(query.pageId));
  }
  const search = params.toString();
  const suffix = search.length > 0 ? `?${search}` : '';
  return apiFetch<ScanRequestsResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/requests${suffix}`,
    { signal },
  );
}
