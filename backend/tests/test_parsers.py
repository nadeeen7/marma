from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Endpoint, EndpointSource, Project, Target
from engine.parsers import (
    MAX_PARSE_BYTES,
    REDACTED_PLACEHOLDER,
    ParserError,
    detect_and_parse,
    is_id_like_param,
    normalize_observed_path,
    normalize_path,
    parse_har,
    parse_openapi,
    parse_postman,
    save_parsed_endpoints,
)

FIXTURES = Path(__file__).parent / "fixtures"


def _read_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_common_path_and_id_helpers() -> None:
    assert normalize_path("api/v1/users/:id/") == "/api/v1/users/{id}"
    assert normalize_path("/orders/<orderId>?expand=1") == "/orders/{orderId}"
    assert normalize_observed_path("/api/users/12345") == ("/api/users/{id}", True)
    assert normalize_observed_path("/orders/550e8400-e29b-41d4-a716-446655440000/items") == (
        "/orders/{id}/items",
        True,
    )
    assert normalize_observed_path("/health") == ("/health", False)
    assert is_id_like_param("user_id") is True
    assert is_id_like_param("orderId") is True
    assert is_id_like_param("id") is True
    assert is_id_like_param("search") is False


def test_parse_openapi3_json() -> None:
    result = parse_openapi(_read_fixture("openapi3.json"))
    assert result.format == "openapi-3.0.3"
    assert result.servers == ["https://api.example.test/v1"]
    assert "bearerAuth" in result.security_schemes
    assert "apiKeyAuth" in result.security_schemes

    by_key = {(ep.method, ep.path): ep for ep in result.endpoints}
    assert set(by_key.keys()) == {
        ("GET", "/health"),
        ("GET", "/users/{user_id}"),
        ("PUT", "/users/{user_id}"),
    }

    health = by_key[("GET", "/health")]
    assert health.requires_auth is False
    assert health.security_schemes == []
    assert health.source == EndpointSource.SPEC

    get_user = by_key[("GET", "/users/{user_id}")]
    assert get_user.requires_auth is True
    assert get_user.security_schemes == ["bearerAuth"]
    param_names = {(p.name, p.location) for p in get_user.params}
    assert ("user_id", "path") in param_names
    assert ("expand", "query") in param_names
    assert get_user.response_schema is not None
    assert "email" in get_user.response_schema["properties"]

    put_user = by_key[("PUT", "/users/{user_id}")]
    assert put_user.requires_auth is True
    assert put_user.security_schemes == ["apiKeyAuth"]
    assert put_user.request_schema is not None
    assert "email" in put_user.request_schema["properties"]


def test_parse_openapi3_yaml() -> None:
    result = parse_openapi(_read_fixture("openapi3.yaml"))
    assert result.format == "openapi-3.1.0"
    assert result.servers == ["https://yaml.example.test"]

    by_key = {(ep.method, ep.path): ep for ep in result.endpoints}
    assert by_key[("GET", "/public/status")].requires_auth is False
    order_ep = by_key[("GET", "/orders/{orderId}")]
    assert order_ep.requires_auth is True
    assert order_ep.deprecated is True
    assert order_ep.response_schema is not None
    assert "total" in order_ep.response_schema["properties"]


def test_parse_swagger2_json() -> None:
    result = parse_openapi(_read_fixture("swagger2.json"))
    assert result.format == "swagger-2.0"
    assert result.servers == ["https://legacy.example.test/api/v2"]
    assert "legacyKey" in result.security_schemes

    by_key = {(ep.method, ep.path): ep for ep in result.endpoints}
    assert by_key[("GET", "/ping")].requires_auth is False

    post_account = by_key[("POST", "/accounts/{id}")]
    assert post_account.requires_auth is True
    assert post_account.security_schemes == ["legacyKey"]
    assert any(p.name == "id" and p.location == "path" for p in post_account.params)
    assert post_account.request_schema is not None
    assert "name" in post_account.request_schema["properties"]
    assert post_account.response_schema is not None


def test_circular_ref_does_not_hang_or_crash() -> None:
    result = parse_openapi(_read_fixture("openapi_circular.json"))
    assert len(result.endpoints) == 1
    assert any("circular" in w.lower() for w in result.warnings)
    schema = result.endpoints[0].response_schema
    assert schema is not None
    assert schema["properties"]["child"]["properties"]["parent"] == {
        "$circular_ref": "#/components/schemas/Node"
    }


def test_remote_ref_is_not_fetched() -> None:
    spec = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Remote Ref", "version": "1.0.0"},
            "paths": {
                "/x": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "https://evil.example/schema.json"}
                                    }
                                },
                            }
                        }
                    }
                }
            },
        }
    )
    result = parse_openapi(spec)
    assert any("external" in w.lower() for w in result.warnings)
    assert result.endpoints[0].response_schema == {
        "$external_ref": "https://evil.example/schema.json"
    }


def test_parse_postman_collection_redacts_secrets() -> None:
    result = parse_postman(_read_fixture("postman_v21.json"))
    assert result.format == "postman-v2.1"
    assert "https://postman.example.test" in result.servers

    serialized = json.dumps(asdict(result))
    forbidden_secrets = [
        "fake-postman-secret-token-xyz",
        "fake-postman-header-key-123",
        "fake-postman-query-tok",
        "fake-form-password-abc",
    ]
    for secret in forbidden_secrets:
        assert secret not in serialized
    assert REDACTED_PLACEHOLDER in serialized
    assert any("redacted" in w.lower() for w in result.warnings)

    by_key = {(ep.method, ep.path): ep for ep in result.endpoints}
    assert set(by_key.keys()) == {
        ("GET", "/api/users/{id}"),
        ("POST", "/api/users"),
        ("GET", "/health"),
        ("POST", "/login"),
    }

    get_user = by_key[("GET", "/api/users/{id}")]
    assert get_user.requires_auth is True
    assert get_user.source == EndpointSource.POSTMAN
    assert get_user.tags == ["Users Folder", "Nested Admin"]

    create_user = by_key[("POST", "/api/users")]
    assert create_user.request_schema is not None
    assert "email" in create_user.request_schema["properties"]

    assert by_key[("GET", "/health")].requires_auth is False
    assert by_key[("POST", "/login")].requires_auth is False
    assert by_key[("POST", "/login")].request_schema is not None


def test_parse_har_dedupes_skips_static_and_strips_secrets() -> None:
    result = parse_har(_read_fixture("sample.har"))
    assert result.format == "har"
    assert "https://har.example.test" in result.servers

    serialized = json.dumps(asdict(result))
    for secret in ("fake-har-bearer-token-999", "fake-har-cookie-888", "fake-har-query-777"):
        assert secret not in serialized

    by_key = {(ep.method, ep.path): ep for ep in result.endpoints}
    assert set(by_key.keys()) == {
        ("GET", "/api/users/{id}"),
        ("POST", "/api/orders/{id}/cancel"),
    }

    get_user = by_key[("GET", "/api/users/{id}")]
    assert get_user.requires_auth is True
    assert get_user.source == EndpointSource.HAR
    assert any(p.name == "id" and p.location == "path" for p in get_user.params)
    assert get_user.response_schema is not None
    assert any("stripped" in w.lower() for w in result.warnings)
    assert any("skipped" in w.lower() for w in result.warnings)


def test_malformed_and_oversized_inputs_rejected() -> None:
    with pytest.raises(ParserError, match="Malformed"):
        parse_openapi("{not valid json: [:::")

    with pytest.raises(ParserError, match="Malformed JSON"):
        parse_postman("openapi: 3.0.0\nnot: json")

    with pytest.raises(ParserError, match="Malformed JSON"):
        parse_har("{bad json")

    oversized = "{" + (" " * (MAX_PARSE_BYTES + 16)) + "}"
    with pytest.raises(ParserError, match="exceeds maximum"):
        detect_and_parse(oversized, filename_hint="big.json")

    deeply_nested = "[" * 80 + "]" * 80
    with pytest.raises(ParserError, match="nesting depth"):
        detect_and_parse(deeply_nested, filename_hint="deep.json")

    with pytest.raises(ParserError, match="Unrecognized"):
        detect_and_parse('{"hello": "world"}', filename_hint="unknown.json")


def test_detect_and_parse_selects_right_parser() -> None:
    assert detect_and_parse(_read_fixture("openapi3.json"), "api.json").format == "openapi-3.0.3"
    assert detect_and_parse(_read_fixture("openapi3.yaml"), "api.yaml").format == "openapi-3.1.0"
    assert detect_and_parse(_read_fixture("swagger2.json"), "swagger.json").format == "swagger-2.0"
    assert detect_and_parse(_read_fixture("postman_v21.json"), "col.json").format == "postman-v2.1"
    assert detect_and_parse(_read_fixture("sample.har"), "traffic.har").format == "har"


def test_save_parsed_endpoints_deduplicates_in_db(db_session: Session) -> None:
    project = Project(name="Parser Save Project")
    target = Target(
        project=project,
        name="Parser Target",
        base_url="https://api.example.test/v1",
        allowed_hosts=["api.example.test"],
    )
    db_session.add_all([project, target])
    db_session.commit()

    parsed = detect_and_parse(_read_fixture("openapi3.json"), "openapi3.json")
    created_first = save_parsed_endpoints(db_session, target.id, parsed)
    assert len(created_first) == 3
    assert all(row.source == EndpointSource.SPEC for row in created_first)

    # Running a second time inserts zero duplicates.
    created_second = save_parsed_endpoints(db_session, target.id, parsed)
    assert created_second == []

    all_rows = list(db_session.scalars(select(Endpoint).where(Endpoint.target_id == target.id)))
    assert len(all_rows) == 3
