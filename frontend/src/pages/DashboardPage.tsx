import { useEffect, useRef, useState } from 'react';
import { toApiError, type ApiError } from '../api/errors';
import { isAbortError } from '../api/guards';
import { createScan } from '../api/scans';
import { BlastRadiusPanel } from '../components/BlastRadiusPanel';
import { ComparisonPanel } from '../components/ComparisonPanel';
import { EvidenceDrawer } from '../components/EvidenceDrawer';
import { IntelligencePanel } from '../components/IntelligencePanel';
import { PerformancePanel } from '../components/PerformancePanel';
import { ProgressPanel } from '../components/ProgressPanel';
import { ScanForm } from '../components/ScanForm';
import { ScanHistoryPanel } from '../components/ScanHistoryPanel';
import { WaterfallPanel } from '../components/WaterfallPanel';
import { isActiveStatus, isTerminalStatus } from '../components/polling';
import { useScanStream } from '../components/useScanStream';
import type { EvidenceSelection } from '../components/evidenceModel';
import { GraphView } from '../graph/GraphView';
import { RequestTable } from '../components/RequestTable';
import type { ScanHistoryItem, ScanRequest } from '../types/api';

interface ActiveScan {
  scanId: string;
  startUrl: string;
  initialWarnings: string[];
}

export function DashboardPage() {
  const [activeScan, setActiveScan] = useState<ActiveScan | null>(null);
  const [isCreating, setIsCreating] = useState(false);
  const [createError, setCreateError] = useState<ApiError | null>(null);
  const createController = useRef<AbortController | null>(null);
  const [evidenceSelection, setEvidenceSelection] = useState<EvidenceSelection | null>(null);
  const [waterfallPageId, setWaterfallPageId] = useState<number | null>(null);
  const [requestedBaseline, setRequestedBaseline] = useState<{
    scanId: string;
    requestKey: number;
  } | null>(null);
  const [requestedBlastDomain, setRequestedBlastDomain] = useState<{
    domain: string;
    requestKey: number;
  } | null>(null);
  const [historyRefreshTrigger, setHistoryRefreshTrigger] = useState(0);
  const baselineRequestSeq = useRef(0);
  const blastDomainRequestSeq = useRef(0);
  const activeScanId = activeScan?.scanId ?? null;

  useEffect(() => {
    return () => {
      createController.current?.abort();
      createController.current = null;
    };
  }, []);

  useEffect(() => {
    setEvidenceSelection(null);
    setWaterfallPageId(null);
    setRequestedBaseline(null);
    setRequestedBlastDomain(null);
  }, [activeScanId]);

  const stream = useScanStream(activeScan?.scanId ?? null);
  const scan = stream.scan;
  const terminalStatus = scan !== null && isTerminalStatus(scan.status);
  const lastTerminalScanKey = useRef<string | null>(null);

  useEffect(() => {
    if (scan === null || !terminalStatus) {
      return;
    }
    const key = `${scan.scan_id}:${scan.status}`;
    if (lastTerminalScanKey.current === key) {
      return;
    }
    lastTerminalScanKey.current = key;
    setHistoryRefreshTrigger((value) => value + 1);
  }, [scan, terminalStatus]);

  const isScanActive =
    activeScan !== null &&
    (scan === null
      ? stream.streamError?.code !== 'SCAN_NOT_FOUND'
      : isActiveStatus(scan.status));

  async function handleCreate(request: ScanRequest): Promise<void> {
    createController.current?.abort();
    const controller = new AbortController();
    createController.current = controller;
    setIsCreating(true);
    setCreateError(null);

    try {
      const created = await createScan(request, controller.signal);
      if (createController.current !== controller) {
        return;
      }
      setActiveScan({
        scanId: created.scan_id,
        startUrl: created.start_url,
        initialWarnings: created.warnings,
      });
      setHistoryRefreshTrigger((value) => value + 1);
    } catch (error) {
      if (createController.current !== controller || isAbortError(error)) {
        return;
      }
      setCreateError(toApiError(error));
    } finally {
      if (createController.current === controller) {
        createController.current = null;
        setIsCreating(false);
      }
    }
  }

  function handleSelectHistoricalScan(item: ScanHistoryItem): void {
    createController.current?.abort();
    createController.current = null;
    setIsCreating(false);
    setCreateError(null);
    setActiveScan({
      scanId: item.scan_id,
      startUrl: item.start_url,
      initialWarnings: [],
    });
  }

  function handleCompareWithActive(item: ScanHistoryItem): void {
    baselineRequestSeq.current += 1;
    setRequestedBaseline({
      scanId: item.scan_id,
      requestKey: baselineRequestSeq.current,
    });
  }

  function handleShowBlastRadius(domain: string): void {
    blastDomainRequestSeq.current += 1;
    setRequestedBlastDomain({
      domain,
      requestKey: blastDomainRequestSeq.current,
    });
  }

  function handleDeletedScan(deletedScanId: string): void {
    if (activeScan?.scanId === deletedScanId) {
      setActiveScan(null);
      setEvidenceSelection(null);
      setWaterfallPageId(null);
      setRequestedBaseline(null);
      setRequestedBlastDomain(null);
    } else if (requestedBaseline?.scanId === deletedScanId) {
      setRequestedBaseline(null);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <main className="mx-auto max-w-5xl space-y-6 px-4 py-10">
        <header>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Internet Archaeologist
          </h1>
          <p className="mt-2 text-sm text-slate-600">
            Run a bounded fixture scan and watch browser-observed progress. Scanned values are shown
            as plain text only.
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Public targets remain disabled while the scanner is in fixture-only mode.
          </p>
        </header>

        <ScanForm
          disabled={isScanActive}
          isSubmitting={isCreating}
          error={createError}
          onSubmit={(request) => void handleCreate(request)}
        />

        <ScanHistoryPanel
          activeScanId={activeScan?.scanId ?? null}
          activeScanStatus={scan?.status ?? null}
          refreshTrigger={historyRefreshTrigger}
          onSelectScan={handleSelectHistoricalScan}
          onCompareWithActive={handleCompareWithActive}
          onDeletedScan={handleDeletedScan}
        />

        <ProgressPanel
          key={`progress-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          startUrl={activeScan?.startUrl ?? null}
          initialWarnings={activeScan?.initialWarnings ?? []}
          scan={scan}
          streamError={stream.streamError}
          onRetry={stream.retry}
        />

        <IntelligencePanel
          key={`intelligence-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          scanStatus={scan?.status ?? null}
          selectedSelection={evidenceSelection}
          onSelectTechnology={(ruleId) => setEvidenceSelection({ kind: 'technology', ruleId })}
          onSelectCategory={(ruleId) => setEvidenceSelection({ kind: 'category', ruleId })}
        />

        <PerformancePanel
          key={`performance-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          scanStatus={scan?.status ?? null}
          selectedRequestId={
            evidenceSelection?.kind === 'request' ? evidenceSelection.requestId : null
          }
          onSelectRequest={(requestId) =>
            setEvidenceSelection({ kind: 'request', requestId })
          }
          onInspectPage={(pageId) => setWaterfallPageId(pageId)}
        />

        <WaterfallPanel
          key={`waterfall-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          scanStatus={scan?.status ?? null}
          pageId={waterfallPageId}
          selectedRequestId={
            evidenceSelection?.kind === 'request' ? evidenceSelection.requestId : null
          }
          onSelectRequest={(requestId) =>
            setEvidenceSelection({ kind: 'request', requestId })
          }
        />

        <GraphView
          key={`graph-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          scanStatus={scan?.status ?? null}
          liveGraph={stream.graph}
          selectedEdgeId={
            evidenceSelection?.kind === 'edge' ? evidenceSelection.edgeId : null
          }
          onSelectEdge={(edgeId) => setEvidenceSelection({ kind: 'edge', edgeId })}
          onShowBlastRadius={handleShowBlastRadius}
        />

        <BlastRadiusPanel
          key={`blast-radius-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          scanStatus={scan?.status ?? null}
          requestedDomain={requestedBlastDomain}
          selectedEdgeId={
            evidenceSelection?.kind === 'edge' ? evidenceSelection.edgeId : null
          }
          onSelectEdge={(edgeId) => setEvidenceSelection({ kind: 'edge', edgeId })}
        />

        <RequestTable
          key={`requests-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          scanStatus={scan?.status ?? null}
          selectedRequestId={
            evidenceSelection?.kind === 'request' ? evidenceSelection.requestId : null
          }
          onSelectRequest={(requestId) =>
            setEvidenceSelection({ kind: 'request', requestId })
          }
        />

        <ComparisonPanel
          key={`comparison-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          startUrl={scan?.start_url ?? activeScan?.startUrl ?? null}
          scanStatus={scan?.status ?? null}
          requestedBaseline={requestedBaseline}
        />

        <EvidenceDrawer
          key={`evidence-${activeScan?.scanId ?? 'no-scan'}`}
          scanId={activeScan?.scanId ?? null}
          selection={evidenceSelection}
          onClose={() => setEvidenceSelection(null)}
          onSelectRequest={(requestId) =>
            setEvidenceSelection({ kind: 'request', requestId })
          }
          onSelectEdge={(edgeId) => setEvidenceSelection({ kind: 'edge', edgeId })}
        />
      </main>
    </div>
  );
}
