import type { BlastRadiusEvidence, BlastRadiusPage, BlastRadiusResource } from '../types/api';

const REASON_LABELS: Record<string, string> = {
  domain_used_by_page: 'Direct request to domain',
  hosted_resource_requested: 'Requested hosted resource',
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
