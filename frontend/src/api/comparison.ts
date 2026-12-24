import { apiFetch } from './client';
import { ApiError } from './errors';
import { isRecord } from './guards';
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

function isScanHistoryPayload(value: unknown): value is ScanHistoryResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.total === 'number' &&
    typeof value.limit === 'number' &&
    typeof value.offset === 'number' &&
    Array.isArray(value.items)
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

export async function listBaselineScans(
  limit = 50,
  offset = 0,
  signal?: AbortSignal,
): Promise<ScanHistoryResponse> {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  const payload = await apiFetch<unknown>(`/api/scans?${params.toString()}`, { signal });
  if (!isScanHistoryPayload(payload)) {
    throw new ApiError('The server returned an unexpected scan history payload.', {
      status: 200,
      code: 'INVALID_RESPONSE',
    });
  }
  return payload;
}
