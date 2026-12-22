import { describe, expect, it } from 'vitest';
import type {
  ApiPatternCluster,
  CapturedRequest,
  ScanPage,
  TechnologyEvidence,
} from '../types/api';
import {
  categoryDisplayName,
  clusterTitle,
  confidenceLabel,
  describeTechnologyEvidence,
  evidenceKindLabel,
  formatClusterContentTypes,
  formatClusterMethods,
  formatPageIds,
  formatRequestIds,
  formatStatusCounts,
  interpretationLabel,
  interpretationTone,
  pageReference,
  requestReference,
} from './intelligenceModel';

const page: ScanPage = {
  id: 1,
  url: 'http://127.0.0.1:8001/',
  norm_key: 'http://127.0.0.1:8001/',
  title: 'Home — Fixture',
  depth: 0,
  status: 'visited',
  visited_at: null,
  links_json: [],
};

const request: CapturedRequest = {
  id: 12,
  page_id: 1,
  url: 'http://127.0.0.1:8001/api/users/123?token=[REDACTED]',
  method: 'GET',
  resource_type: 'fetch',
  status_code: 200,
  started_ms: 5,
  duration_ms: 10,
  size_bytes: 100,
  failed: false,
  failure_text: null,
  blocked: false,
  redirected_from_id: null,
  page_url: 'http://127.0.0.1:8001/',
  page_title: 'Home — Fixture',
};

const evidence: TechnologyEvidence = {
  kind: 'html_marker',
  page_id: 1,
  request_id: null,
  field: 'meta_generator',
  observed_value: 'WordPress 6.4',
  matched_pattern: '^WordPress',
};

describe('intelligence model', () => {
  it('maps interpretations to the three evidence labels', () => {
    expect(interpretationTone('observed')).toBe('observed');
    expect(interpretationTone(' Inferred ')).toBe('inferred');
    expect(interpretationTone('UNKNOWN')).toBe('unknown');
    expect(interpretationTone('other')).toBe('unknown');
    expect(interpretationLabel('observed')).toBe('Observed');
    expect(interpretationLabel('inferred')).toBe('Inferred');
    expect(interpretationLabel('unknown')).toBe('Unknown');
    expect(interpretationLabel('other')).toBe('Unknown');
    expect(interpretationLabel('')).toBe('Unknown');
  });

  it('formats category, evidence kind, and confidence labels safely', () => {
    expect(categoryDisplayName('analytics')).toBe('Analytics');
    expect(categoryDisplayName('tag_manager')).toBe('Tag manager');
    expect(categoryDisplayName('error_monitoring')).toBe('Error monitoring');
    expect(categoryDisplayName('custom_category')).toBe('custom_category');
    expect(categoryDisplayName('  ')).toBe('Unknown category');
    expect(evidenceKindLabel('script_url')).toBe('Script URL');
    expect(evidenceKindLabel('response_header')).toBe('Response header');
    expect(evidenceKindLabel('custom_kind')).toBe('custom_kind');
    expect(evidenceKindLabel('')).toBe('Evidence');
    expect(confidenceLabel('high')).toBe('High');
    expect(confidenceLabel('MEDIUM')).toBe('Medium');
    expect(confidenceLabel('low')).toBe('Low');
    expect(confidenceLabel('certain')).toBe('certain');
    expect(confidenceLabel('')).toBe('—');
  });

  it('formats page, request, status, method, and content-type lists', () => {
    expect(formatPageIds([1, 2])).toBe('Page #1, Page #2');
    expect(formatPageIds([])).toBe('None recorded');
    expect(formatRequestIds([6, 7])).toBe('#6, #7');
    expect(formatRequestIds([])).toBe('None recorded');
    expect(
      formatStatusCounts([
        { status_code: 200, count: 2 },
        { status_code: null, count: 1 },
      ]),
    ).toBe('200 ×2, no status ×1');
    expect(formatStatusCounts([])).toBe('No status recorded');
    expect(formatClusterMethods(['POST', ' GET ', ''])).toBe('POST, GET');
    expect(formatClusterMethods([])).toBe('—');
    expect(formatClusterContentTypes(['application/json', ' '])).toBe('application/json');
    expect(formatClusterContentTypes([])).toBe('—');
  });

  it('builds cluster titles, page references, and request references', () => {
    const cluster: ApiPatternCluster = {
      host: 'api.example.com',
      path_pattern: '/api/users/{id}',
      interpretation: 'inferred',
      request_count: 1,
      request_ids: [12],
      methods: ['GET'],
      page_ids: [1],
      status_counts: [{ status_code: 200, count: 1 }],
      content_types: ['application/json'],
      sample_urls: [],
      unique_url_count: 1,
      duration_ms_count: 1,
      duration_ms_total: 10,
      duration_ms_min: 10,
      duration_ms_max: 10,
    };
    expect(clusterTitle(cluster)).toBe('api.example.com/api/users/{id}');
    expect(clusterTitle({ ...cluster, host: ' ', path_pattern: '/x' })).toBe('/x');
    expect(clusterTitle({ ...cluster, host: '', path_pattern: '' })).toBe('API pattern');
    expect(pageReference([page], 1)).toBe('Page #1 · Home — Fixture');
    expect(pageReference([{ ...page, title: null }], 1)).toBe(
      'Page #1 · http://127.0.0.1:8001/',
    );
    expect(pageReference([page], 99)).toBe('Page #99 (not found in this scan export)');
    expect(requestReference([request], 12)).toBe(
      'Request #12 · GET http://127.0.0.1:8001/api/users/123?token=[REDACTED]',
    );
    expect(requestReference([request], 99)).toBe(
      'Request #99 (not found in this scan export)',
    );
  });

  it('describes technology evidence with optional field names', () => {
    expect(describeTechnologyEvidence(evidence)).toBe('HTML marker · field meta_generator');
    expect(describeTechnologyEvidence({ ...evidence, kind: 'script_url', field: null })).toBe(
      'Script URL',
    );
    expect(describeTechnologyEvidence({ ...evidence, kind: '', field: ' ' })).toBe('Evidence');
  });
});
