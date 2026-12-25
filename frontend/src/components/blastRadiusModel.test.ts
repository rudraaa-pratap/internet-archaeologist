import { describe, expect, it } from 'vitest';
import type {
  BlastRadiusPage,
  BlastRadiusReplayError,
  BlastRadiusReplayMarkerChange,
  BlastRadiusReplayMissingResource,
  BlastRadiusReplayPage,
  BlastRadiusResource,
} from '../types/api';
import {
  blastReasonLabel,
  blastReasonSummary,
  pageBlastSubtitle,
  partyLabel,
  primaryEvidenceEdgeId,
  replayErrorDetail,
  replayErrorKindLabel,
  replayErrorSourceLabel,
  replayMarkerChangeDetail,
  replayMissingReasonLabel,
  replayMissingResourceDetail,
  replayOutcomeLabel,
  replayPageBaselineDetail,
  replayPageOutcomeDetail,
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

const replayPage: BlastRadiusReplayPage = {
  stable_key: 'page:http://127.0.0.1:8001/',
  url: 'http://127.0.0.1:8001/',
  baseline_status: 'visited',
  baseline_title: 'Home',
  replay_outcome: 'visited',
  replay_status_code: 200,
  replay_title: 'Home',
  navigation_error: null,
  baseline_markers: {},
  replay_markers: {},
  markers_compared: true,
  baseline_resource_count: 2,
  replay_request_count: 3,
};

const replayError: BlastRadiusReplayError = {
  page_stable_key: 'page:http://127.0.0.1:8001/',
  page_url: 'http://127.0.0.1:8001/',
  source: 'request',
  kind: 'blocked',
  url: 'http://localhost:8001/tracker.js',
  resource_type: 'script',
  status_code: null,
  failure_text: 'DOMAIN_BLOCKED',
  baseline_had_error: false,
  new_in_replay: true,
};

const replayMissing: BlastRadiusReplayMissingResource = {
  page_stable_key: 'page:http://127.0.0.1:8001/',
  page_url: 'http://127.0.0.1:8001/',
  stable_key: 'resource:http://localhost:8001/tracker.js',
  url: 'http://localhost:8001/tracker.js',
  norm_key: 'http://localhost:8001/tracker.js',
  hostname: 'localhost',
  resource_types: ['script'],
  is_blocked_domain: true,
  baseline_request_count: 1,
  reason: 'blocked',
  replay_status_code: null,
  replay_failure_text: 'DOMAIN_BLOCKED',
};

const markerChange: BlastRadiusReplayMarkerChange = {
  page_stable_key: 'page:http://127.0.0.1:8001/',
  page_url: 'http://127.0.0.1:8001/',
  key: 'global:React',
  baseline: 'present',
  replay: null,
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

  it('maps replay labels and falls back to raw values', () => {
    expect(replayOutcomeLabel('visited')).toBe('Rendered');
    expect(replayOutcomeLabel('http_error')).toBe('HTTP error');
    expect(replayOutcomeLabel('future')).toBe('future');
    expect(replayErrorKindLabel('blocked')).toBe('Blocked');
    expect(replayErrorKindLabel('future')).toBe('future');
    expect(replayErrorSourceLabel('navigation')).toBe('Page navigation');
    expect(replayErrorSourceLabel('request')).toBe('Request');
    expect(replayErrorSourceLabel('future')).toBe('future');
    expect(replayMissingReasonLabel('not_requested')).toBe('Not requested');
    expect(replayMissingReasonLabel('blocked')).toBe('Blocked');
    expect(replayMissingReasonLabel('future')).toBe('future');
  });

  it('formats replay page, error, missing-resource and marker details', () => {
    expect(replayPageBaselineDetail(replayPage)).toBe('visited · Home');
    expect(
      replayPageBaselineDetail({ ...replayPage, baseline_title: '  ' }),
    ).toBe('visited');
    expect(replayPageOutcomeDetail(replayPage)).toBe(
      'HTTP 200 · Home · DOM markers compared · 2 baseline resources · 3 replay requests',
    );
    expect(
      replayPageOutcomeDetail({
        ...replayPage,
        replay_status_code: null,
        replay_title: null,
        navigation_error: 'DOMAIN_BLOCKED',
        markers_compared: false,
        baseline_resource_count: 1,
        replay_request_count: 1,
      }),
    ).toBe(
      'DOMAIN_BLOCKED · DOM markers not compared · 1 baseline resource · 1 replay request',
    );
    expect(replayErrorDetail(replayError)).toBe(
      'script · DOMAIN_BLOCKED · new in replay',
    );
    expect(
      replayErrorDetail({
        ...replayError,
        kind: 'http_error',
        resource_type: null,
        status_code: 500,
        failure_text: null,
        new_in_replay: false,
      }),
    ).toBe('HTTP 500 · also in baseline');
    expect(replayMissingResourceDetail(replayMissing)).toBe(
      'localhost · script · Blocked · blocked domain · 1 baseline request · DOMAIN_BLOCKED',
    );
    expect(
      replayMissingResourceDetail({
        ...replayMissing,
        is_blocked_domain: false,
        reason: 'not_requested',
        baseline_request_count: 2,
        replay_status_code: null,
        replay_failure_text: null,
      }),
    ).toBe('localhost · script · Not requested · 2 baseline requests');
    expect(replayMarkerChangeDetail(markerChange)).toBe(
      'global:React: present → absent',
    );
  });
});
