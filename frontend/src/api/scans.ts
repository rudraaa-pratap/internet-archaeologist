import { apiFetch } from './client';
import type {
  ScanCancelResponse,
  ScanCreateResponse,
  ScanRequest,
  ScanStatusResponse,
} from '../types/api';

export function createScan(input: ScanRequest, signal?: AbortSignal): Promise<ScanCreateResponse> {
  return apiFetch<ScanCreateResponse>('/api/scans', {
    method: 'POST',
    body: JSON.stringify(input),
    signal,
  });
}

export function getScan(scanId: string, signal?: AbortSignal): Promise<ScanStatusResponse> {
  return apiFetch<ScanStatusResponse>(`/api/scans/${encodeURIComponent(scanId)}`, { signal });
}

export function cancelScan(scanId: string, signal?: AbortSignal): Promise<ScanCancelResponse> {
  return apiFetch<ScanCancelResponse>(`/api/scans/${encodeURIComponent(scanId)}/cancel`, {
    method: 'POST',
    signal,
  });
}
