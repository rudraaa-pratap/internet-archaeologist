import { readJsonResponse, responseApiError } from './client';
import { ApiError } from './errors';
import { isAbortError, isRecord } from './guards';
import type {
  GraphEdge,
  GraphNode,
  ScanConfig,
  ScanCounters,
  ScanEventBatch,
  ScanGraphResponse,
  ScanStatus,
  ScanStatusResponse,
  ScanStreamEvent,
} from '../types/api';

function isScanStatus(value: unknown): value is ScanStatus {
  return (
    value === 'queued' ||
    value === 'running' ||
    value === 'completed' ||
    value === 'cancelled' ||
    value === 'failed'
  );
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string';
}

function isNullableNumber(value: unknown): value is number | null {
  return value === null || (typeof value === 'number' && Number.isFinite(value));
}

function isScanConfig(value: unknown): value is ScanConfig {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.max_pages === 'number' &&
    typeof value.max_depth === 'number' &&
    typeof value.same_origin_only === 'boolean' &&
    typeof value.page_timeout_ms === 'number' &&
    typeof value.settle_time_ms === 'number'
  );
}

function isScanCounters(value: unknown): value is ScanCounters {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.pages_visited === 'number' &&
    typeof value.requests_captured === 'number' &&
    typeof value.domains === 'number' &&
    typeof value.blocked_requests === 'number' &&
    typeof value.failed_requests === 'number'
  );
}

function isScanStatusResponse(value: unknown): value is ScanStatusResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.scan_id === 'string' &&
    typeof value.start_url === 'string' &&
    isScanStatus(value.status) &&
    isNullableString(value.started_at) &&
    isNullableString(value.finished_at) &&
    isNullableNumber(value.elapsed_ms) &&
    isScanCounters(value.counters) &&
    isScanConfig(value.config) &&
    Array.isArray(value.warnings) &&
    value.warnings.every((warning) => typeof warning === 'string') &&
    typeof value.cancel_requested === 'boolean' &&
    isNullableString(value.error)
  );
}

function isGraphNode(value: unknown): value is GraphNode {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === 'number' &&
    (value.node_type === 'page' ||
      value.node_type === 'domain' ||
      value.node_type === 'resource') &&
    typeof value.stable_key === 'string' &&
    typeof value.label === 'string' &&
    isRecord(value.metadata)
  );
}

function isGraphEdge(value: unknown): value is GraphEdge {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.id === 'number' &&
    typeof value.source_id === 'number' &&
    typeof value.target_id === 'number' &&
    (value.relation === 'PAGE_LINKS_TO' ||
      value.relation === 'DOMAIN_USED_BY_PAGE' ||
      value.relation === 'PAGE_REQUESTED' ||
      value.relation === 'RESOURCE_HOSTED_ON') &&
    isNullableNumber(value.request_id) &&
    isNullableNumber(value.evidence_page_id) &&
    isRecord(value.metadata)
  );
}

function isScanGraphResponse(value: unknown): value is ScanGraphResponse {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.scan_id === 'string' &&
    isScanStatus(value.status) &&
    (value.view === 'overview' || value.view === 'expanded') &&
    isNullableString(value.domain) &&
    Array.isArray(value.nodes) &&
    value.nodes.every(isGraphNode) &&
    Array.isArray(value.edges) &&
    value.edges.every(isGraphEdge)
  );
}

function isScanStreamEvent(value: unknown): value is ScanStreamEvent {
  if (!isRecord(value)) {
    return false;
  }
  if (value.type === 'scan_status') {
    return isScanStatusResponse(value.data);
  }
  if (value.type === 'graph') {
    return isScanGraphResponse(value.data);
  }
  return false;
}

function isScanEventBatch(value: unknown): value is ScanEventBatch {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value.scan_id === 'string' &&
    typeof value.seq === 'number' &&
    Number.isInteger(value.seq) &&
    value.seq >= 1 &&
    Array.isArray(value.events) &&
    value.events.every(isScanStreamEvent)
  );
}

function invalidStreamError(status: number | null): ApiError {
  return new ApiError('The live progress stream sent an invalid event.', {
    status,
    code: 'INVALID_RESPONSE',
  });
}

export interface StreamScanEventsOptions {
  lastEventId?: number;
  signal?: AbortSignal;
  onBatch: (batch: ScanEventBatch) => void;
}

/**
 * Open the Phase 8c SSE endpoint with fetch streaming and deliver parsed
 * `scan_batch` frames in order. Resolves when the server closes the stream.
 */
export async function streamScanEvents(
  scanId: string,
  options: StreamScanEventsOptions,
): Promise<void> {
  let response: Response;
  try {
    const headers = new Headers({ Accept: 'text/event-stream' });
    if (options.lastEventId !== undefined && options.lastEventId > 0) {
      headers.set('Last-Event-ID', String(options.lastEventId));
    }
    response = await fetch(`/api/scans/${encodeURIComponent(scanId)}/events`, {
      headers,
      signal: options.signal,
    });
  } catch (error) {
    if (isAbortError(error)) {
      throw error;
    }
    throw new ApiError(
      'Could not reach the backend API. Check that the server is running on port 8000 and try again.',
      { status: null, code: 'NETWORK_ERROR' },
    );
  }

  if (!response.ok) {
    let payload: unknown;
    try {
      payload = await readJsonResponse(response);
    } catch (error) {
      if (isAbortError(error)) {
        throw error;
      }
      payload = undefined;
    }
    throw responseApiError(response, payload);
  }

  const body = response.body;
  if (body === null) {
    throw invalidStreamError(response.status);
  }

  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let eventName: string | null = null;
  let dataLines: string[] = [];

  const onAbort = (): void => {
    void reader.cancel().catch(() => {
      // The stream may already be closed; cancellation is best-effort.
    });
  };
  if (options.signal !== undefined) {
    if (options.signal.aborted) {
      onAbort();
    } else {
      options.signal.addEventListener('abort', onAbort, { once: true });
    }
  }

  const dispatchFrame = (): void => {
    if (dataLines.length === 0) {
      eventName = null;
      return;
    }
    const name = eventName;
    const rawData = dataLines.join('\n');
    eventName = null;
    dataLines = [];
    if (name !== 'scan_batch') {
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawData) as unknown;
    } catch {
      throw invalidStreamError(response.status);
    }
    if (!isScanEventBatch(parsed)) {
      throw invalidStreamError(response.status);
    }
    options.onBatch(parsed);
  };

  const processLine = (line: string): void => {
    if (line.length === 0) {
      dispatchFrame();
      return;
    }
    if (line.startsWith(':')) {
      return;
    }
    const colonIndex = line.indexOf(':');
    const field = colonIndex === -1 ? line : line.slice(0, colonIndex);
    let value = colonIndex === -1 ? '' : line.slice(colonIndex + 1);
    if (value.startsWith(' ')) {
      value = value.slice(1);
    }
    if (field === 'event') {
      eventName = value;
    } else if (field === 'data') {
      dataLines.push(value);
    }
  };

  const consumeBufferedLines = (flush: boolean): void => {
    for (;;) {
      let lineEnd = -1;
      for (let index = 0; index < buffer.length; index += 1) {
        const char = buffer[index];
        if (char === '\n' || char === '\r') {
          lineEnd = index;
          break;
        }
      }
      if (lineEnd === -1) {
        if (flush && buffer.length > 0) {
          processLine(buffer);
          buffer = '';
        }
        return;
      }
      const line = buffer.slice(0, lineEnd);
      let nextIndex = lineEnd + 1;
      if (buffer[lineEnd] === '\r') {
        if (nextIndex >= buffer.length) {
          if (!flush) {
            return;
          }
        } else if (buffer[nextIndex] === '\n') {
          nextIndex += 1;
        }
      }
      buffer = buffer.slice(nextIndex);
      processLine(line);
    }
  };

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value !== undefined) {
        buffer += decoder.decode(value, { stream: true });
        consumeBufferedLines(false);
      }
    }
    buffer += decoder.decode();
    consumeBufferedLines(true);
    dispatchFrame();
  } catch (error) {
    if (isAbortError(error) || error instanceof ApiError) {
      throw error;
    }
    throw new ApiError('The connection was interrupted while reading the response.', {
      status: response.status,
      code: 'NETWORK_ERROR',
    });
  } finally {
    options.signal?.removeEventListener('abort', onAbort);
    try {
      reader.releaseLock();
    } catch {
      // The stream may already be closed or errored; nothing else to release.
    }
  }
}
