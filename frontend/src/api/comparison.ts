import { apiFetch } from './client';
import { ApiError } from './errors';
import { isRecord } from './guards';
import { listScans } from './history';
import type { ScanComparisonResponse, ScanHistoryResponse } from '../types/api';

function isComparisonPayload(value: unknown): value is ScanComparisonResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.base_scan_id === 'string' &&
    typeof value.candidate_scan_id === 'string' &&
    typeof value.comparable === 'boolean' &&
    Array.isArray(value.warnings) &&
    isRecord(value.summary) &&
    isRecord(value.pages) &&
    isRecord(value.domains) &&
    isRecord(value.resources) &&
    typeof value.limitations === 'string'
  );
}

export async function compareScans(
  candidateScanId: string,
  baseScanId: string,
  signal?: AbortSignal,
): Promise<ScanComparisonResponse> {
  const params = new URLSearchParams({ base_scan_id: baseScanId });
  const payload = await apiFetch<unknown>(
    `/api/scans/${encodeURIComponent(candidateScanId)}/compare?${params.toString()}`,
    { signal },
  );
  if (!isComparisonPayload(payload)) {
    throw new ApiError('The server returned an unexpected comparison payload.', {
      status: 200,
      code: 'INVALID_RESPONSE',
    });
  }
  return payload;
}

export function listBaselineScans(
  limit = 50,
  offset = 0,
  signal?: AbortSignal,
): Promise<ScanHistoryResponse> {
  return listScans(limit, offset, signal);
}
