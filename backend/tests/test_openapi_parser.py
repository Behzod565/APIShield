import json
import pytest

from backend.app.services.openapi_parser import (
    parse_openapi,
    OpenAPIParseError,
)


def test_parse_openapi_30_json():
    specification = {
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": {
            "/users": {
                "get": {
                    "operationId": "listUsers",
                    "summary": "List users",
                },
                "post": {
                    "operationId": "createUser",
                },
            }
        },
    }

    result = parse_openapi(json.dumps(specification))

    assert result["openapi_version"] == "3.0.3"
    assert result["title"] == "Test API"
    assert result["endpoint_count"] == 2
    assert result["endpoints"][0]["method"] == "GET"
    assert result["endpoints"][1]["method"] == "POST"


def test_parse_openapi_31_yaml():
    specification = """
openapi: 3.1.0
info:
  title: YAML API
  version: 1.0.0
paths:
  /health:
    get:
      summary: Health check
"""

    result = parse_openapi(specification)

    assert result["openapi_version"] == "3.1.0"
    assert result["title"] == "YAML API"
    assert result["endpoint_count"] == 1
    assert result["endpoints"][0]["path"] == "/health"


def test_global_security_is_inherited():
    specification = """
openapi: 3.0.3
info:
  title: Secure API
  version: 1.0.0
security:
  - bearerAuth: []
paths:
  /profile:
    get:
      operationId: getProfile
"""

    result = parse_openapi(specification)
    endpoint = result["endpoints"][0]

    assert endpoint["security"] == [{"bearerAuth": []}]
    assert endpoint["security_defined"] is True


def test_operation_security_overrides_global_security():
    specification = """
openapi: 3.0.3
info:
  title: API
  version: 1.0.0
security:
  - bearerAuth: []
paths:
  /public:
    get:
      security: []
"""

    result = parse_openapi(specification)

    assert result["endpoints"][0]["security"] == []


def test_invalid_version_is_rejected():
    specification = """
openapi: 2.0
info:
  title: Old API
paths: {}
"""

    with pytest.raises(OpenAPIParseError):
        parse_openapi(specification)


def test_malformed_yaml_is_rejected():
    with pytest.raises(OpenAPIParseError):
        parse_openapi("openapi: [invalid")


def test_missing_paths_is_rejected():
    specification = """
openapi: 3.0.3
info:
  title: API
  version: 1.0.0
"""

    with pytest.raises(OpenAPIParseError):
        parse_openapi(specification)


def test_path_parameters_are_inherited_and_operation_parameters_override():
    specification = """
openapi: 3.0.3
info:
  title: Parameter API
  version: 1.0.0
paths:
  /organizations/{organization_id}/users:
    parameters:
      - name: organization_id
        in: path
        required: true
        schema:
          type: string
      - name: limit
        in: query
        schema:
          type: integer
    get:
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
            default: 20
"""

    result = parse_openapi(specification)
    parameters = result["endpoints"][0]["parameters"]

    assert len(parameters) == 2

    by_name = {parameter["name"]: parameter for parameter in parameters}

    assert by_name["organization_id"]["in"] == "path"
    assert by_name["limit"]["schema"]["default"] == 20


def test_local_parameter_reference_is_resolved():
    specification = """
openapi: 3.0.3
info:
  title: Reference API
  version: 1.0.0
paths:
  /organizations/{organization_id}:
    get:
      parameters:
        - $ref: '#/components/parameters/OrganizationId'
components:
  parameters:
    OrganizationId:
      name: organization_id
      in: path
      required: true
      schema:
        type: string
"""

    result = parse_openapi(specification)
    parameter = result["endpoints"][0]["parameters"][0]

    assert parameter["name"] == "organization_id"
    assert parameter["in"] == "path"
    assert parameter["required"] is True


def test_unresolved_local_reference_is_rejected():
    specification = """
openapi: 3.0.3
info:
  title: Reference API
  version: 1.0.0
paths:
  /users:
    get:
      parameters:
        - $ref: '#/components/parameters/Unknown'
"""

    with pytest.raises(OpenAPIParseError, match="Unresolved reference"):
        parse_openapi(specification)


def test_external_reference_is_rejected():
    specification = """
openapi: 3.0.3
info:
  title: Reference API
  version: 1.0.0
paths:
  /users:
    get:
      parameters:
        - $ref: 'https://example.com/parameters.yaml'
"""

    with pytest.raises(OpenAPIParseError, match="Only local"):
        parse_openapi(specification)


def test_security_schemes_are_extracted():
    specification = """
openapi: 3.0.3
info:
  title: Security API
  version: 1.0.0
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
    apiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
    oauthAuth:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: https://example.com/token
          scopes:
            users:read: Read users
paths:
  /users:
    get:
      security:
        - bearerAuth: []
        - apiKeyAuth: []
"""

    result = parse_openapi(specification)
    schemes = result["security_schemes"]

    assert schemes["bearerAuth"]["type"] == "http"
    assert schemes["bearerAuth"]["scheme"] == "bearer"
    assert schemes["apiKeyAuth"]["in"] == "header"
    assert schemes["apiKeyAuth"]["name"] == "X-API-Key"
    assert schemes["oauthAuth"]["type"] == "oauth2"
    assert "users:read" in (
        schemes["oauthAuth"]["flows"]["clientCredentials"]["scopes"]
    )


def test_missing_security_schemes_returns_empty_dictionary():
    specification = """
openapi: 3.0.3
info:
  title: Public API
  version: 1.0.0
paths:
  /health:
    get: {}
"""

    result = parse_openapi(specification)

    assert result["security_schemes"] == {}
