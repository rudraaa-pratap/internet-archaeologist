import { apiFetch } from './client';
import { ApiError } from './errors';
import { isRecord } from './guards';
import type { ScanDeleteResponse, ScanHistoryResponse } from '../types/api';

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

function isScanDeletePayload(value: unknown): value is ScanDeleteResponse {
  if (!isRecord(value)) {
    return false;
  }
  return typeof value.scan_id === 'string' && typeof value.deleted === 'boolean';
}

export async function listScans(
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

export async function deleteScan(
  scanId: string,
  signal?: AbortSignal,
): Promise<ScanDeleteResponse> {
  const payload = await apiFetch<unknown>(`/api/scans/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
    signal,
  });
  if (!isScanDeletePayload(payload)) {
    throw new ApiError('The server returned an unexpected delete response.', {
      status: 200,
      code: 'INVALID_RESPONSE',
    });
  }
  return payload;
}
