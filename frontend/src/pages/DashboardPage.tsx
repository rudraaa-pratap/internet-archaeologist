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

  const navItems: Array<{ href: string; label: string }> = [
    { href: '#scan', label: 'Scan' },
    { href: '#history', label: 'History' },
    { href: '#progress', label: 'Progress' },
    { href: '#intelligence', label: 'Intelligence' },
    { href: '#performance', label: 'Performance' },
    { href: '#waterfall', label: 'Waterfall' },
    { href: '#graph', label: 'Graph' },
    { href: '#blast-radius', label: 'Blast radius' },
    { href: '#requests', label: 'Requests' },
    { href: '#comparison', label: 'Comparison' },
  ];

  return (
    <div className="min-h-screen">
      <header className="site-header">
        <div className="relative mx-auto flex max-w-6xl flex-col gap-7 px-4 py-10 sm:px-6 lg:flex-row lg:items-end lg:justify-between lg:py-12">
          <div className="max-w-2xl">
            <p className="header-eyebrow">Digital excavation · observed evidence only</p>
            <div className="mt-4 flex items-start gap-4">
              <svg viewBox="0 0 48 48" className="h-12 w-12 shrink-0" aria-hidden="true">
                <rect
                  x="1"
                  y="1"
                  width="46"
                  height="46"
                  rx="12"
                  fill="rgba(217,119,6,0.14)"
                  stroke="#b45309"
                  strokeWidth="1.5"
                />
                <path d="M11 16h26" stroke="#f5d08a" strokeWidth="2" strokeLinecap="round" />
                <path d="M14 24h20" stroke="#d97706" strokeWidth="2" strokeLinecap="round" />
                <path d="M18 32h12" stroke="#2a9d95" strokeWidth="2" strokeLinecap="round" />
                <circle cx="24" cy="24" r="2.4" fill="#f5d08a" />
              </svg>
              <div>
                <h1 className="text-3xl font-semibold tracking-tight text-[#fbf6ea] sm:text-4xl">
                  Internet Archaeologist
                </h1>
                <p className="mt-2 max-w-xl text-sm leading-relaxed text-[#cfc2ad]">
                  Dig beneath a site&rsquo;s surface. Run a bounded browser scan, watch the observed
                  trail accumulate, and trace every page, domain, and resource back to its evidence.
                </p>
              </div>
            </div>
          </div>

          <div className="header-card w-full max-w-xs shrink-0">
            <p className="header-eyebrow text-[#e2a45c]">Field protocol</p>
            <div className="mt-2">
              <div className="header-fact">
                <span>Evidence class</span>
                <strong>Observed / Inferred</strong>
              </div>
              <div className="header-fact">
                <span>Rendering</span>
                <strong>Plain text only</strong>
              </div>
              <div className="header-fact">
                <span>Secrets</span>
                <strong>Redacted, never stored</strong>
              </div>
              <div className="header-fact">
                <span>Mode</span>
                <strong>Fixture-safe by default</strong>
              </div>
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-[#a99b85]">
              Public targets remain disabled while the scanner is in fixture-only mode. Scanned
              values are shown as plain text only.
            </p>
          </div>
        </div>
      </header>

      <nav aria-label="Dashboard sections" className="section-nav">
        <div className="mx-auto flex max-w-6xl items-center gap-5 overflow-x-auto px-4 py-1.5 sm:px-6">
          <span className="hidden shrink-0 font-mono text-[0.62rem] uppercase tracking-[0.18em] text-[#a6957c] md:inline">
            Excavation log
          </span>
          {navItems.map((item) => (
            <a key={item.href} href={item.href}>
              {item.label}
            </a>
          ))}
        </div>
      </nav>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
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

      <footer className="site-footer">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-6 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <p>
            Internet Archaeologist · evidence-backed website investigation. Scan only sites you own
            or have permission to inspect.
          </p>
          <p className="font-mono text-[0.68rem] uppercase tracking-[0.12em] text-slate-500">
            Observed data rendered as plain text
          </p>
        </div>
      </footer>
    </div>
  );
}
