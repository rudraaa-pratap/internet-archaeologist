import type {
  BlastRadiusEvidence,
  BlastRadiusPage,
  BlastRadiusReplayError,
  BlastRadiusReplayMarkerChange,
  BlastRadiusReplayMissingResource,
  BlastRadiusReplayPage,
  BlastRadiusResource,
} from '../types/api';

const REASON_LABELS: Record<string, string> = {
  domain_used_by_page: 'Direct request to domain',
  hosted_resource_requested: 'Requested hosted resource',
};

const REPLAY_OUTCOME_LABELS: Record<string, string> = {
  visited: 'Rendered',
  http_error: 'HTTP error',
  blocked: 'Blocked',
  failed: 'Failed',
  skipped: 'Skipped',
};

const REPLAY_ERROR_KIND_LABELS: Record<string, string> = {
  blocked: 'Blocked',
  failed: 'Failed',
  unfinished: 'Unfinished',
  http_error: 'HTTP error',
};

const REPLAY_MISSING_REASON_LABELS: Record<string, string> = {
  not_requested: 'Not requested',
  blocked: 'Blocked',
  failed: 'Failed',
  unfinished: 'Unfinished',
  http_error: 'HTTP error',
  unknown: 'Unknown',
};

export function blastReasonLabel(reason: string): string {
  return REASON_LABELS[reason] ?? reason;
}

export function blastReasonSummary(reasons: string[]): string {
  if (reasons.length === 0) {
    return 'Connected in stored graph';
  }
  return reasons.map(blastReasonLabel).join(' · ');
}

export function primaryEvidenceEdgeId(evidence: BlastRadiusEvidence): number | null {
  for (const edgeId of evidence.edge_ids) {
    if (Number.isInteger(edgeId)) {
      return edgeId;
    }
  }
  return null;
}

export function pageBlastSubtitle(page: BlastRadiusPage): string {
  const parts: string[] = [];
  if (page.title !== null && page.title.trim().length > 0) {
    parts.push(page.title);
  }
  if (page.depth !== null) {
    parts.push(`depth ${page.depth}`);
  }
  if (page.page_status !== null && page.page_status.trim().length > 0) {
    parts.push(page.page_status);
  }
  return parts.join(' · ');
}

export function requestCountLabel(count: number): string {
  return `${count} request${count === 1 ? '' : 's'}`;
}

export function resourceTypesLabel(types: string[]): string {
  if (types.length === 0) {
    return 'Unknown type';
  }
  return types.join(', ');
}

export function partyLabel(isFirstParty: boolean): string {
  return isFirstParty ? 'First-party' : 'Third-party';
}

export function requestingPagesLabel(resource: BlastRadiusResource): string {
  const count = resource.requesting_page_node_ids.length;
  return `${count} page${count === 1 ? '' : 's'}`;
}

export function replayOutcomeLabel(outcome: string): string {
  return REPLAY_OUTCOME_LABELS[outcome] ?? outcome;
}

export function replayErrorKindLabel(kind: string): string {
  return REPLAY_ERROR_KIND_LABELS[kind] ?? kind;
}

export function replayErrorSourceLabel(source: string): string {
  if (source === 'navigation') {
    return 'Page navigation';
  }
  if (source === 'request') {
    return 'Request';
  }
  return source;
}

export function replayMissingReasonLabel(reason: string): string {
  return REPLAY_MISSING_REASON_LABELS[reason] ?? reason;
}

export function replayMarkerValueLabel(value: string | null): string {
  return value === null || value.length === 0 ? 'absent' : value;
}

export function replayPageBaselineDetail(page: BlastRadiusReplayPage): string {
  const parts = [page.baseline_status];
  if (page.baseline_title !== null && page.baseline_title.trim().length > 0) {
    parts.push(page.baseline_title);
  }
  return parts.join(' · ');
}

export function replayPageOutcomeDetail(page: BlastRadiusReplayPage): string {
  const parts: string[] = [];
  if (page.replay_status_code !== null) {
    parts.push(`HTTP ${page.replay_status_code}`);
  }
  if (page.replay_title !== null && page.replay_title.trim().length > 0) {
    parts.push(page.replay_title);
  }
  if (page.navigation_error !== null && page.navigation_error.trim().length > 0) {
    parts.push(page.navigation_error);
  }
  parts.push(page.markers_compared ? 'DOM markers compared' : 'DOM markers not compared');
  parts.push(
    `${page.baseline_resource_count} baseline resource${
      page.baseline_resource_count === 1 ? '' : 's'
    } · ${page.replay_request_count} replay request${
      page.replay_request_count === 1 ? '' : 's'
    }`,
  );
  return parts.join(' · ');
}

export function replayErrorDetail(item: BlastRadiusReplayError): string {
  const parts: string[] = [];
  if (item.resource_type !== null && item.resource_type.length > 0) {
    parts.push(item.resource_type);
  }
  if (item.status_code !== null) {
    parts.push(`HTTP ${item.status_code}`);
  }
  if (item.failure_text !== null && item.failure_text.length > 0) {
    parts.push(item.failure_text);
  }
  parts.push(item.new_in_replay ? 'new in replay' : 'also in baseline');
  return parts.join(' · ');
}

export function replayMissingResourceDetail(
  item: BlastRadiusReplayMissingResource,
): string {
  const parts = [
    item.hostname,
    resourceTypesLabel(item.resource_types),
    replayMissingReasonLabel(item.reason),
  ];
  if (item.is_blocked_domain) {
    parts.push('blocked domain');
  }
  parts.push(
    `${item.baseline_request_count} baseline request${
      item.baseline_request_count === 1 ? '' : 's'
    }`,
  );
  if (item.replay_status_code !== null) {
    parts.push(`HTTP ${item.replay_status_code}`);
  }
  if (item.replay_failure_text !== null && item.replay_failure_text.length > 0) {
    parts.push(item.replay_failure_text);
  }
  return parts.join(' · ');
}

export function replayMarkerChangeDetail(
  change: BlastRadiusReplayMarkerChange,
): string {
  return `${change.key}: ${replayMarkerValueLabel(change.baseline)} → ${replayMarkerValueLabel(change.replay)}`;
}
