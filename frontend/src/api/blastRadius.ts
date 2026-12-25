import { apiFetch } from './client';
import { ApiError } from './errors';
import { isRecord } from './guards';
import type {
  ScanBlastRadiusReplayResponse,
  ScanBlastRadiusResponse,
} from '../types/api';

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

function isReplaySummary(value: unknown): boolean {
  if (!isRecord(value)) {
    return false;
  }
  return [
    'baseline_pages',
    'replayed_pages',
    'skipped_pages',
    'navigation_errors',
    'missing_resources',
    'new_errors',
    'dom_marker_changes',
    'replay_requests',
    'replay_blocked_requests',
    'replay_failed_requests',
  ].every((key) => typeof value[key] === 'number' && Number.isFinite(value[key]));
}

function isBlastRadiusReplayPayload(
  value: unknown,
): value is ScanBlastRadiusReplayResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.scan_id === 'string' &&
    typeof value.status === 'string' &&
    typeof value.domain === 'string' &&
    Array.isArray(value.hostnames) &&
    typeof value.is_first_party === 'boolean' &&
    typeof value.basis === 'string' &&
    isReplaySummary(value.summary) &&
    Array.isArray(value.pages) &&
    Array.isArray(value.errors) &&
    Array.isArray(value.missing_resources) &&
    Array.isArray(value.dom_marker_changes) &&
    Array.isArray(value.warnings) &&
    value.warnings.every((warning) => typeof warning === 'string') &&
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

export async function replayScanBlastRadius(
  scanId: string,
  domain: string,
  signal?: AbortSignal,
): Promise<ScanBlastRadiusReplayResponse> {
  const params = new URLSearchParams({ domain });
  const payload = await apiFetch<unknown>(
    `/api/scans/${encodeURIComponent(scanId)}/blast-radius/replay?${params.toString()}`,
    { method: 'POST', signal },
  );
  if (!isBlastRadiusReplayPayload(payload)) {
    throw new ApiError('The server returned an unexpected replay payload.', {
      status: 200,
      code: 'INVALID_RESPONSE',
    });
  }
  return payload;
}
