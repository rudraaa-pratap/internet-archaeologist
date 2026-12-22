import { apiFetch } from './client';
import type { PageWaterfallResponse, ScanPerformanceResponse } from '../types/api';

export function getScanPerformance(
  scanId: string,
  signal?: AbortSignal,
): Promise<ScanPerformanceResponse> {
  return apiFetch<ScanPerformanceResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/performance`,
    { signal },
  );
}

export function getPageWaterfall(
  scanId: string,
  pageId: number,
  signal?: AbortSignal,
): Promise<PageWaterfallResponse> {
  return apiFetch<PageWaterfallResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/pages/${encodeURIComponent(String(pageId))}/waterfall`,
    { signal },
  );
}
