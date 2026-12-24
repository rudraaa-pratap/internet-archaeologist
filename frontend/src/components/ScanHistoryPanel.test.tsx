import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ScanHistoryItem, ScanHistoryResponse } from '../types/api';
import { ScanHistoryPanel } from './ScanHistoryPanel';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeHistoryItem(overrides: Partial<ScanHistoryItem> = {}): ScanHistoryItem {
  return {
    scan_id: 'scan-1',
    start_url: 'http://127.0.0.1:8001/',
    status: 'completed',
    started_at: '2026-01-01T00:00:00Z',
    finished_at: '2026-01-01T00:00:05Z',
    elapsed_ms: 5000,
    error: null,
    warnings_count: 0,
    config: { max_pages: 20, max_depth: 2 },
    counters: {
      pages_visited: 5,
      requests_captured: 27,
      domains: 2,
      blocked_requests: 0,
      failed_requests: 0,
    },
    environment: { region: 'lab', browser: 'chromium', browser_version: '131.0' },
    ...overrides,
  };
}

describe('ScanHistoryPanel', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('stays collapsed until requested, paginates, and changes page size', async () => {
    const page1: ScanHistoryResponse = {
      total: 12,
      limit: 10,
      offset: 0,
      items: Array.from({ length: 10 }, (_, idx) =>
        makeHistoryItem({
          scan_id: `scan-${idx + 1}`,
          start_url: `http://127.0.0.1:8001/p${idx + 1}`,
        }),
      ),
    };
    const page2: ScanHistoryResponse = {
      total: 12,
      limit: 10,
      offset: 10,
      items: [
        makeHistoryItem({ scan_id: 'scan-11', start_url: 'http://127.0.0.1:8001/p11' }),
        makeHistoryItem({ scan_id: 'scan-12', start_url: 'http://127.0.0.1:8001/p12' }),
      ],
    };
    const size25: ScanHistoryResponse = {
      total: 12,
      limit: 25,
      offset: 0,
      items: [makeHistoryItem({ scan_id: 'scan-1' })],
    };

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(page1))
      .mockResolvedValueOnce(jsonResponse(page2))
      .mockResolvedValueOnce(jsonResponse(size25));
    vi.stubGlobal('fetch', fetchMock);

    render(
      <ScanHistoryPanel
        activeScanId={null}
        activeScanStatus={null}
        refreshTrigger={0}
        onSelectScan={vi.fn()}
        onCompareWithActive={vi.fn()}
        onDeletedScan={vi.fn()}
      />,
    );

    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Load scan history' }));
    await waitFor(() => {
      expect(screen.getByText('Showing 1–10 of 12')).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      '/api/scans?limit=10&offset=0',
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(screen.getByText('Showing 11–12 of 12')).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/scans?limit=10&offset=10',
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );

    fireEvent.change(screen.getByLabelText('Per page'), { target: { value: '25' } });
    await waitFor(() => {
      expect(fetchMock).toHaveBeenNthCalledWith(
        3,
        '/api/scans?limit=25&offset=0',
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
    });
  });

  it('supports opening, comparing, deleting with confirmation, and plain-text XSS safety', async () => {
    const xssUrl = 'http://127.0.0.1:8001/?q=<img src=x onerror="window.__xss=1">';
    const xssError = '<script>window.__xss=2</script> failed';
    const initial: ScanHistoryResponse = {
      total: 2,
      limit: 10,
      offset: 0,
      items: [
        makeHistoryItem({
          scan_id: 'scan-active',
          start_url: 'http://127.0.0.1:8001/active',
          status: 'completed',
        }),
        makeHistoryItem({
          scan_id: 'scan-old',
          start_url: xssUrl,
          status: 'failed',
          error: xssError,
        }),
      ],
    };
    const afterDelete: ScanHistoryResponse = {
      total: 1,
      limit: 10,
      offset: 0,
      items: [
        makeHistoryItem({
          scan_id: 'scan-active',
          start_url: 'http://127.0.0.1:8001/active',
          status: 'completed',
        }),
      ],
    };

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(initial))
      .mockResolvedValueOnce(jsonResponse({ scan_id: 'scan-old', deleted: true }))
      .mockResolvedValueOnce(jsonResponse(afterDelete));
    vi.stubGlobal('fetch', fetchMock);

    const onSelectScan = vi.fn();
    const onCompareWithActive = vi.fn();
    const onDeletedScan = vi.fn();

    const { container } = render(
      <ScanHistoryPanel
        activeScanId="scan-active"
        activeScanStatus="completed"
        refreshTrigger={0}
        onSelectScan={onSelectScan}
        onCompareWithActive={onCompareWithActive}
        onDeletedScan={onDeletedScan}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Load scan history' }));
    await waitFor(() => {
      expect(screen.getByText('Showing 1–2 of 2')).toBeInTheDocument();
    });

    expect(screen.getByText(xssUrl)).toBeInTheDocument();
    expect(screen.getByText(`Error: ${xssError}`)).toBeInTheDocument();
    expect(container.querySelector('img, script, a')).toBeNull();

    // Active scan button is disabled for the currently viewed scan.
    expect(screen.getByRole('button', { name: 'Open scan scan-active' })).toBeDisabled();
    expect(
      screen.getByRole('button', { name: 'Compare scan-active with active scan' }),
    ).toBeDisabled();

    // Open and compare buttons work for non-active scan.
    fireEvent.click(screen.getByRole('button', { name: 'Open scan scan-old' }));
    expect(onSelectScan).toHaveBeenCalledWith(
      expect.objectContaining({ scan_id: 'scan-old' }),
    );

    fireEvent.click(
      screen.getByRole('button', { name: 'Compare scan-old with active scan' }),
    );
    expect(onCompareWithActive).toHaveBeenCalledWith(
      expect.objectContaining({ scan_id: 'scan-old' }),
    );

    // Two-step delete confirmation triggers DELETE and refreshes list.
    fireEvent.click(screen.getByRole('button', { name: 'Delete scan scan-old' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm delete scan scan-old' }));

    await waitFor(() => {
      expect(onDeletedScan).toHaveBeenCalledWith('scan-old');
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/scans/scan-old',
      expect.objectContaining({ method: 'DELETE' }),
    );
    await waitFor(() => {
      expect(screen.getByText('Showing 1–1 of 1')).toBeInTheDocument();
    });
  });

  it('disables delete for running scans and surfaces load/delete errors', async () => {
    const history: ScanHistoryResponse = {
      total: 1,
      limit: 10,
      offset: 0,
      items: [makeHistoryItem({ scan_id: 'scan-running', status: 'running' })],
    };

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({ error: { code: 'NETWORK_ERROR', message: 'Temporary error' } }, 500),
      )
      .mockResolvedValueOnce(jsonResponse(history));
    vi.stubGlobal('fetch', fetchMock);

    render(
      <ScanHistoryPanel
        activeScanId={null}
        activeScanStatus={null}
        refreshTrigger={0}
        onSelectScan={vi.fn()}
        onCompareWithActive={vi.fn()}
        onDeletedScan={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Load scan history' }));
    await waitFor(() => {
      expect(screen.getByText('Temporary error')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Retry history' }));
    await waitFor(() => {
      expect(screen.getByText('Running')).toBeInTheDocument();
    });

    const list = screen.getByRole('list', { name: 'Stored scans' });
    expect(
      within(list).getByRole('button', { name: 'Delete scan scan-running' }),
    ).toBeDisabled();
  });
});
