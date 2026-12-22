"""Phase 7a tests: API pattern clustering for observed XHR/fetch requests."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.analysis.intelligence.api_patterns import (
    cluster_api_requests,
    normalize_api_path,
)


def _req(
    req_id: int,
    url: str,
    *,
    page_id: int = 1,
    resource_type: str = "xhr",
    method: str = "GET",
    status_code: int | None = 200,
    duration_ms: float | None = 10.0,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=req_id,
        page_id=page_id,
        url=url,
        method=method,
        resource_type=resource_type,
        status_code=status_code,
        duration_ms=duration_ms,
    )


@pytest.mark.parametrize(
    "path, expected",
    [
        ("", "/"),
        ("/", "/"),
        ("/api/users/123", "/api/users/{id}"),
        ("/api/users/123/", "/api/users/{id}"),
        ("/api//v1///42/items", "/api/v1/{id}/items"),
        ("/api/users/550e8400-e29b-41d4-a716-446655440000", "/api/users/{uuid}"),
        ("/api/sessions/deadbeefcafe1234", "/api/sessions/{hex}"),
        ("/api/items/deadbee", "/api/items/deadbee"),
        ("/api/items/v2", "/api/items/v2"),
        ("api/relative/7", "/api/relative/{id}"),
    ],
)
def test_normalize_api_path(path: str, expected: str) -> None:
    assert normalize_api_path(path) == expected


def test_cluster_groups_by_host_and_pattern_and_retains_original_urls() -> None:
    requests = [
        _req(
            3,
            "https://api.site.test/api/users/123?include=roles&keyword=abc",
            method="get",
            page_id=2,
            status_code=200,
            duration_ms=30.0,
        ),
        _req(
            1,
            "https://api.site.test/api/users/456",
            method="POST",
            page_id=1,
            status_code=201,
            duration_ms=10.0,
        ),
        _req(
            2,
            "https://api.site.test/api/users/789",
            method="GET",
            page_id=1,
            status_code=404,
            duration_ms=None,
        ),
        _req(4, "https://api.site.test/api/orders/1", page_id=1, status_code=500),
        _req(5, "https://other.test/api/users/1", page_id=1),
    ]
    clusters = cluster_api_requests(
        list(reversed(requests)),
        content_types_by_request={
            3: "Application/JSON; charset=utf-8",
            1: "application/json",
            2: None,
        },
    )
    assert [(cluster.host, cluster.path_pattern) for cluster in clusters] == [
        ("api.site.test", "/api/orders/{id}"),
        ("api.site.test", "/api/users/{id}"),
        ("other.test", "/api/users/{id}"),
    ]
    users = clusters[1]
    assert users.interpretation == "inferred"
    assert users.request_count == 3
    assert users.request_ids == (1, 2, 3)
    assert users.methods == ("GET", "POST")
    assert users.page_ids == (1, 2)
    assert users.status_counts == ((200, 1), (201, 1), (404, 1))
    assert users.content_types == ("application/json",)
    assert users.sample_urls == (
        "https://api.site.test/api/users/456",
        "https://api.site.test/api/users/789",
        "https://api.site.test/api/users/123?include=roles&keyword=abc",
    )
    assert users.unique_url_count == 3
    assert users.duration_ms_count == 2
    assert users.duration_ms_total == 40.0
    assert users.duration_ms_min == 10.0
    assert users.duration_ms_max == 30.0


def test_cluster_includes_fetch_and_xhr_only_and_skips_non_http_urls() -> None:
    requests = [
        _req(1, "https://site.test/api/items/1", resource_type="fetch"),
        _req(2, "https://site.test/api/items/2", resource_type="XHR"),
        _req(3, "https://site.test/assets/app.js", resource_type="script"),
        _req(4, "https://site.test/", resource_type="document"),
        _req(5, "data:application/json,{}", resource_type="fetch"),
        _req(6, "blob:https://site.test/abc", resource_type="xhr"),
        _req(7, "not a url", resource_type="fetch"),
    ]
    clusters = cluster_api_requests(requests)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster.request_count == 2
    assert cluster.request_ids == (1, 2)
    assert cluster.sample_urls == (
        "https://site.test/api/items/1",
        "https://site.test/api/items/2",
    )


def test_cluster_handles_missing_status_duration_and_content_type() -> None:
    requests = [
        _req(1, "https://site.test/api/items/1", status_code=None, duration_ms=None, method=""),
        _req(2, "https://site.test/api/items/2", status_code=None, duration_ms=5.0, method="post"),
    ]
    clusters = cluster_api_requests(requests, content_types_by_request={1: "; charset=utf-8"})
    cluster = clusters[0]
    assert cluster.status_counts == ((None, 2),)
    assert cluster.methods == ("POST",)
    assert cluster.content_types == ()
    assert cluster.duration_ms_count == 1
    assert cluster.duration_ms_total == 5.0
    assert cluster.duration_ms_min == 5.0
    assert cluster.duration_ms_max == 5.0


def test_cluster_caps_sample_urls_but_reports_unique_count() -> None:
    requests = [
        _req(index, f"https://site.test/api/items/{index}") for index in range(1, 26)
    ]
    clusters = cluster_api_requests(requests)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster.request_count == 25
    assert cluster.unique_url_count == 25
    assert len(cluster.sample_urls) == 20
    assert cluster.sample_urls[0] == "https://site.test/api/items/1"
    assert cluster.sample_urls[-1] == "https://site.test/api/items/20"
