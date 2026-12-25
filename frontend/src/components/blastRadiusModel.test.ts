import { describe, expect, it } from 'vitest';
import type { BlastRadiusPage, BlastRadiusResource } from '../types/api';
import {
  blastReasonLabel,
  blastReasonSummary,
  pageBlastSubtitle,
  partyLabel,
  primaryEvidenceEdgeId,
  requestCountLabel,
  requestingPagesLabel,
  resourceTypesLabel,
} from './blastRadiusModel';

const page: BlastRadiusPage = {
  node_id: 1,
  stable_key: 'page:http://127.0.0.1:8001/',
  url: 'http://127.0.0.1:8001/',
  title: 'Home',
  depth: 0,
  page_status: 'visited',
  reasons: ['domain_used_by_page'],
  request_count: 1,
  status_mix: {
    http_status_counts: [{ status_code: 200, count: 1 }],
    blocked: 0,
    failed: 0,
    unfinished: 0,
    unknown: 0,
  },
  evidence: { edge_ids: [], request_ids: [] },
};

const resource: BlastRadiusResource = {
  node_id: 2,
  stable_key: 'resource:http://localhost:8001/a.js',
  url: 'http://localhost:8001/a.js',
  norm_key: 'http://localhost:8001/a.js',
  hostname: 'localhost',
  resource_types: ['script'],
  is_first_party: false,
  request_count: 1,
  status_mix: {
    http_status_counts: [{ status_code: 200, count: 1 }],
    blocked: 0,
    failed: 0,
    unfinished: 0,
    unknown: 0,
  },
  requesting_page_node_ids: [1],
  evidence: { edge_ids: [5, 6], request_ids: [9] },
};

describe('blastRadiusModel', () => {
  it('maps reason codes and falls back to the raw code', () => {
    expect(blastReasonLabel('domain_used_by_page')).toBe('Direct request to domain');
    expect(blastReasonLabel('hosted_resource_requested')).toBe(
      'Requested hosted resource',
    );
    expect(blastReasonLabel('future_reason')).toBe('future_reason');
    expect(blastReasonSummary([])).toBe('Connected in stored graph');
    expect(
      blastReasonSummary(['domain_used_by_page', 'hosted_resource_requested']),
    ).toBe('Direct request to domain · Requested hosted resource');
  });

  it('picks the first valid evidence edge id', () => {
    expect(primaryEvidenceEdgeId({ edge_ids: [], request_ids: [] })).toBeNull();
    expect(primaryEvidenceEdgeId({ edge_ids: [5, 6], request_ids: [] })).toBe(5);
  });

  it('formats page subtitles, counts, types, party and requesting pages', () => {
    expect(pageBlastSubtitle(page)).toBe('Home · depth 0 · visited');
    expect(pageBlastSubtitle({ ...page, title: '  ', depth: null, page_status: null })).toBe('');
    expect(requestCountLabel(1)).toBe('1 request');
    expect(requestCountLabel(2)).toBe('2 requests');
    expect(resourceTypesLabel(['script', 'image'])).toBe('script, image');
    expect(resourceTypesLabel([])).toBe('Unknown type');
    expect(partyLabel(true)).toBe('First-party');
    expect(partyLabel(false)).toBe('Third-party');
    expect(requestingPagesLabel(resource)).toBe('1 page');
    expect(requestingPagesLabel({ ...resource, requesting_page_node_ids: [1, 2] })).toBe(
      '2 pages',
    );
  });
});
