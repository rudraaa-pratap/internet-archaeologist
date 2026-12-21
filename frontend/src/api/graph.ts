import { apiFetch } from './client';
import type { GraphView, ScanGraphResponse } from '../types/api';

export interface GraphQuery {
  view?: GraphView;
  domain?: string;
  firstParty?: boolean;
  resourceType?: string;
}

export function getScanGraph(
  scanId: string,
  query: GraphQuery = {},
  signal?: AbortSignal,
): Promise<ScanGraphResponse> {
  const params = new URLSearchParams();
  if (query.view !== undefined) {
    params.set('view', query.view);
  }
  if (query.domain !== undefined && query.domain.length > 0) {
    params.set('domain', query.domain);
  }
  if (query.firstParty !== undefined) {
    params.set('first_party', String(query.firstParty));
  }
  if (query.resourceType !== undefined && query.resourceType.length > 0) {
    params.set('resource_type', query.resourceType);
  }
  const search = params.toString();
  const suffix = search.length > 0 ? `?${search}` : '';
  return apiFetch<ScanGraphResponse>(`/api/scans/${encodeURIComponent(scanId)}/graph${suffix}`, {
    signal,
  });
}
