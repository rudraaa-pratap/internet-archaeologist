import { apiFetch } from './client';
import { ApiError } from './errors';
import { isRecord } from './guards';
import type { ScanBlastRadiusResponse } from '../types/api';

function isBlastRadiusPayload(value: unknown): value is ScanBlastRadiusResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.scan_id === 'string' &&
    typeof value.status === 'string' &&
    typeof value.domain === 'string' &&
    Array.isArray(value.hostnames) &&
    typeof value.is_first_party === 'boolean' &&
    typeof value.estimate === 'boolean' &&
    typeof value.basis === 'string' &&
    isRecord(value.summary) &&
    Array.isArray(value.pages) &&
    Array.isArray(value.resources) &&
    typeof value.limitations === 'string'
  );
}

export async function getScanBlastRadius(
  scanId: string,
  domain: string,
  signal?: AbortSignal,
): Promise<ScanBlastRadiusResponse> {
  const params = new URLSearchParams({ domain });
  const payload = await apiFetch<unknown>(
    `/api/scans/${encodeURIComponent(scanId)}/blast-radius?${params.toString()}`,
    { signal },
  );
  if (!isBlastRadiusPayload(payload)) {
    throw new ApiError('The server returned an unexpected blast-radius payload.', {
      status: 200,
      code: 'INVALID_RESPONSE',
    });
  }
  return payload;
}
