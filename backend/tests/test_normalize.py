"""Unit tests for URL normalization, redaction, scope checks, and link resolution."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.analysis.normalize import (
    REDACTED_PLACEHOLDER,
    in_scope,
    normalize,
    redact_url,
    resolve_link,
)


class TestNormalize:
    def test_lowercase_scheme_and_host_preserving_path_case(self) -> None:
        assert normalize("HTTP://Example.COM/MixedCase/Path") == "http://example.com/MixedCase/Path"
        assert normalize("HTTPS://SUB.Example.ORG/Docs") == "https://sub.example.org/Docs"

    def test_drops_default_ports_and_keeps_non_default_ports(self) -> None:
        assert normalize("http://example.com:80/page") == "http://example.com/page"
        assert normalize("https://example.com:443/page") == "https://example.com/page"
        # Non-default ports (including swapped 443 on http / 80 on https) are preserved
        assert normalize("http://example.com:8080/page") == "http://example.com:8080/page"
        assert normalize("https://example.com:8443/page") == "https://example.com:8443/page"
        assert normalize("http://example.com:443/page") == "http://example.com:443/page"
        assert normalize("https://example.com:80/page") == "https://example.com:80/page"

    def test_ipv6_hosts_and_default_ports(self) -> None:
        assert normalize("http://[::1]:80/a") == "http://[::1]/a"
        assert normalize("https://[::1]:443/a") == "https://[::1]/a"
        assert normalize("http://[::1]:8001/a") == "http://[::1]:8001/a"

    def test_strips_fragments_and_trailing_question_mark(self) -> None:
        assert normalize("https://example.com/page#section") == "https://example.com/page"
        assert normalize("https://example.com/page?") == "https://example.com/page"
        assert normalize("https://example.com/page?#frag") == "https://example.com/page"

    def test_empty_path_becomes_slash_and_trailing_slash_is_preserved(self) -> None:
        assert normalize("https://example.com") == "https://example.com/"
        assert normalize("https://example.com/") == "https://example.com/"
        # Trailing slashes on non-root paths must NOT be stripped
        assert normalize("https://example.com/dir/") == "https://example.com/dir/"
        assert normalize("https://example.com/dir") == "https://example.com/dir"
        assert normalize("https://example.com/dir/") != normalize("https://example.com/dir")

    def test_repeated_slashes_collapsed_without_stripping_trailing_slash(self) -> None:
        assert normalize("https://example.com///") == "https://example.com/"
        assert normalize("https://example.com//a///b//c") == "https://example.com/a/b/c"
        assert normalize("https://example.com//a//b//") == "https://example.com/a/b/"

    def test_percent_encoding_normalized_uppercase_hex_and_unreserved_decoded(self) -> None:
        # Unreserved (~, A, 1, -, ., _) decoded; reserved (%2f, %3a) and UTF-8 (%c3%a9) uppercased
        url = "https://example.com/%7euser/%41%31%2d%2e%5f/a%2fb%3ac/caf%c3%a9/"
        assert normalize(url) == "https://example.com/~user/A1-._/a%2Fb%3Ac/caf%C3%A9/"
        # Query percent-encoding also normalized
        assert normalize("https://example.com/q?a=%7e1&b=%2f") == "https://example.com/q?a=~1&b=%2F"

    def test_strips_tracking_params_and_canonicalizes_remaining_query(self) -> None:
        u1 = "https://example.com/search?utm_source=news&b=2&fbclid=fb123&a=1&gclid=g456&UTM_CAMPAIGN=fall"
        u2 = "https://EXAMPLE.COM:443/search?a=1&b=2#top"
        assert normalize(u1) == "https://example.com/search?a=1&b=2"
        assert normalize(u1) == normalize(u2)

    def test_only_tracking_params_drops_question_mark(self) -> None:
        assert normalize("https://example.com/item?utm_medium=email&gclid=999") == "https://example.com/item"

    def test_redacts_sensitive_query_values_in_norm_key(self) -> None:
        u = "https://example.com/cb?access_token=xyz&b=2&apiKey=secret123"
        norm = normalize(u)
        assert norm == f"https://example.com/cb?access_token={REDACTED_PLACEHOLDER}&apiKey={REDACTED_PLACEHOLDER}&b=2"
        assert "xyz" not in norm
        assert "secret123" not in norm


class TestRedactUrlStorageSeparation:
    @pytest.mark.parametrize(
        "param_name",
        [
            "token",
            "access_token",
            "TOKEN",
            "key",
            "apiKey",
            "auth",
            "oauth_state",
            "session",
            "session_id",
            "password",
            "userPassword",
            "secret",
            "client_secret",
            "code",
            "auth_code",
            "signature",
            "sig_signature",
            "keyword",
            "zipcode",
        ],
    )
    def test_redact_url_masks_all_sensitive_substrings_case_insensitively(self, param_name: str) -> None:
        raw = f"https://Example.COM:8443/Path?{param_name}=super-secret-value&safe=ok#frag"
        redacted = redact_url(raw)
        assert redacted == f"https://Example.COM:8443/Path?{param_name}=[REDACTED]&safe=ok#frag"
        assert "super-secret-value" not in redacted

    def test_redact_url_keeps_original_form_separate_from_norm_key(self) -> None:
        real_url = "https://Example.COM:443/Login/?utm_source=ad&session_id=s123&z=9&a=1#panel"
        stored_url = redact_url(real_url)
        norm_key = normalize(real_url)

        # Stored URL preserves original casing, port, tracking param, order, and fragment, but redacts secret
        assert stored_url == "https://Example.COM:443/Login/?utm_source=ad&session_id=[REDACTED]&z=9&a=1#panel"
        # norm_key normalizes for deduplication and also redacts secret
        assert norm_key == "https://example.com/Login/?a=1&session_id=[REDACTED]&z=9"
        # Real URL remains untouched for crawler navigation
        assert "s123" in real_url

    def test_redact_url_handles_percent_encoded_key_and_blank_flag(self) -> None:
        assert redact_url("https://example.com/p?%74oken=abc&flag") == "https://example.com/p?%74oken=[REDACTED]&flag"
        assert redact_url("https://example.com/p") == "https://example.com/p"


class TestInScope:
    def test_strict_same_origin_with_default_ports(self) -> None:
        scan = SimpleNamespace(start_url="http://Example.COM:80/start", same_origin_only=True)
        assert in_scope("http://example.com/other", scan) is True
        assert in_scope("http://example.com:80/other", scan) is True
        assert in_scope("https://example.com/other", scan) is False
        assert in_scope("http://example.com:8080/other", scan) is False
        assert in_scope("http://sub.example.com/other", scan) is False
        assert in_scope("http://other.com/other", scan) is False

    def test_https_default_port_and_fixture_hosts(self) -> None:
        https_scan = {"start_url": "https://example.com:443/a", "same_origin_only": True}
        assert in_scope("https://EXAMPLE.com/b", https_scan) is True
        assert in_scope("https://example.com:8443/b", https_scan) is False

        fixture_scan = {"start_url": "http://127.0.0.1:8001/", "same_origin_only": True}
        assert in_scope("http://127.0.0.1:8001/about", fixture_scan) is True
        assert in_scope("http://localhost:8001/about", fixture_scan) is False

    def test_same_origin_only_false_allows_other_http_https_origins(self) -> None:
        scan = SimpleNamespace(start_url="https://example.com/", config_json={"same_origin_only": False})
        assert in_scope("https://cdn.other.org/script.js", scan) is True
        assert in_scope("http://another.example.net:8080/page", scan) is True
        assert in_scope("ftp://another.example.net/file", scan) is False

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "not-a-url",
            "/relative/path",
            "javascript:alert(1)",
            "mailto:user@example.com",
            "http://example.com:abc/path",
            "http://example.com:99999/path",
            "http://example.com:0/path",
            "http://example.com:/path",
            "http://[::1/path",
            "http:///path",
        ],
    )
    def test_in_scope_never_crashes_on_malformed_or_invalid_ports(self, bad_url: str) -> None:
        scan = SimpleNamespace(start_url="http://example.com/", same_origin_only=True)
        assert in_scope(bad_url, scan) is False
        permissive_scan = SimpleNamespace(start_url="http://example.com/", same_origin_only=False)
        assert in_scope(bad_url, permissive_scan) is False


class TestResolveLink:
    def test_resolves_relative_links_against_final_post_redirect_url(self) -> None:
        final_url = "https://example.com/v2/guide/intro.html?view=full"
        assert resolve_link(final_url, "next.html") == "https://example.com/v2/guide/next.html"
        assert resolve_link(final_url, "../faq#q1") == "https://example.com/v2/faq"
        assert resolve_link(final_url, "/about/") == "https://example.com/about/"
        assert resolve_link(final_url, "?page=2#top") == "https://example.com/v2/guide/intro.html?page=2"
        assert resolve_link(final_url, "//sub.example.com/a#h") == "https://sub.example.com/a"
        assert resolve_link(final_url, "  https://example.com/x#frag  ") == "https://example.com/x"

    def test_returns_unredacted_url_for_navigation_while_redact_url_protects_storage(self) -> None:
        resolved = resolve_link("https://example.com/", "/callback?code=real-code&next=/home#done")
        assert resolved == "https://example.com/callback?code=real-code&next=/home"
        assert redact_url(resolved) == "https://example.com/callback?code=[REDACTED]&next=/home"

    @pytest.mark.parametrize(
        "ignored_href",
        [
            "",
            "   ",
            "#",
            "#section-1",
            "  #top  ",
            "mailto:test@example.com",
            "MAILTO:test@example.com",
            "javascript:void(0)",
            "javascript:alert(1)",
            "java\tscript:alert(1)",
            "tel:+1-555-0199",
            "data:text/plain;base64,SGVsbG8=",
            "blob:https://example.com/1234",
            "about:blank",
            "ftp://example.com/archive.zip",
        ],
    )
    def test_ignores_non_http_and_fragment_only_links(self, ignored_href: str) -> None:
        assert resolve_link("https://example.com/page", ignored_href) is None

    @pytest.mark.parametrize(
        "userinfo_href",
        [
            "https://user:pass@example.com/admin",
            "https://user@example.com/admin",
            "https://@example.com/admin",
            "//user:pass@example.com/admin",
        ],
    )
    def test_drops_links_containing_userinfo(self, userinfo_href: str) -> None:
        assert resolve_link("https://example.com/page", userinfo_href) is None

    @pytest.mark.parametrize(
        "malformed_href",
        [
            "http://example.com:abc/path",
            "http://example.com:70000/path",
            "http://example.com:0/path",
            "http://example.com:/path",
            "http://[::1/path",
            "http:///no-host",
            "https://",
        ],
    )
    def test_resolve_link_never_crashes_on_invalid_ports_or_malformed_urls(self, malformed_href: str) -> None:
        assert resolve_link("https://example.com/page", malformed_href) is None

    def test_resolve_link_returns_none_when_base_url_is_malformed(self) -> None:
        assert resolve_link("http://example.com:99999/page", "next.html") is None
        assert resolve_link("not-a-url", "next.html") is None
