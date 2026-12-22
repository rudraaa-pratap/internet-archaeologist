import { apiFetch } from './client';
import type { ScanIntelligenceResponse } from '../types/api';

export function getScanIntelligence(
  scanId: string,
  signal?: AbortSignal,
): Promise<ScanIntelligenceResponse> {
  return apiFetch<ScanIntelligenceResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/intelligence`,
    { signal },
  );
}
