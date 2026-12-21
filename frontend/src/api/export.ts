import { apiFetch } from './client';
import type { ScanExportResponse } from '../types/api';

export function getScanExport(
  scanId: string,
  signal?: AbortSignal,
): Promise<ScanExportResponse> {
  return apiFetch<ScanExportResponse>(`/api/scans/${encodeURIComponent(scanId)}/export`, {
    signal,
  });
}
