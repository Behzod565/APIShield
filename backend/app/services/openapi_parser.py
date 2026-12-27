from typing import Any

import yaml


HTTP_METHODS = {
    "get", "post", "put", "patch", "delete",
    "options", "head", "trace",
}


class OpenAPIParseError(ValueError):
    pass


def resolve_local_ref(
    reference: str,
    specification: dict[str, Any],
    stack: set[str] | None = None,
) -> Any:
    if not isinstance(reference, str) or not reference.startswith("#/"):
        raise OpenAPIParseError("Only local OpenAPI references are supported")

    if stack is None:
        stack = set()

    if reference in stack:
        raise OpenAPIParseError("Circular reference detected")

    stack = stack | {reference}
    current: Any = specification

    for part in reference[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")

        if not isinstance(current, dict) or part not in current:
            raise OpenAPIParseError(f"Unresolved reference: {reference}")

        current = current[part]

    if isinstance(current, dict) and "$ref" in current:
        return resolve_local_ref(current["$ref"], specification, stack)

    return current


def resolve_parameter(
    parameter: Any,
    specification: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(parameter, dict):
        raise OpenAPIParseError("Parameter must be an object")

    if "$ref" in parameter:
        resolved = resolve_local_ref(parameter["$ref"], specification)

        if not isinstance(resolved, dict):
            raise OpenAPIParseError("Referenced parameter must be an object")

        return resolved

    return parameter


def merge_parameters(
    path_parameters: list,
    operation_parameters: list,
    specification: dict[str, Any],
) -> list:
    merged = {}

    for parameter in path_parameters + operation_parameters:
        resolved = resolve_parameter(parameter, specification)
        key = (resolved.get("name"), resolved.get("in"))
        merged[key] = resolved

    return list(merged.values())


def parse_openapi(content: str) -> dict[str, Any]:
    try:
        specification = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise OpenAPIParseError(
            "Invalid JSON or YAML specification"
        ) from exc

    if not isinstance(specification, dict):
        raise OpenAPIParseError("Specification must be an object")

    version = specification.get("openapi")

    if not isinstance(version, str) or not (
        version.startswith("3.0.") or version.startswith("3.1.")
    ):
        raise OpenAPIParseError(
            "Only OpenAPI 3.0.x and 3.1.x are supported"
        )

    info = specification.get("info")
    paths = specification.get("paths")

    if not isinstance(info, dict):
        raise OpenAPIParseError("Specification must contain an info object")

    if not isinstance(paths, dict):
        raise OpenAPIParseError("Specification must contain a paths object")

    global_security = specification.get("security", [])

    if not isinstance(global_security, list):
        raise OpenAPIParseError("Global security must be a list")

    components = specification.get("components", {})

    if not isinstance(components, dict):
        raise OpenAPIParseError("Components must be an object")

    security_schemes = components.get("securitySchemes", {})

    if not isinstance(security_schemes, dict):
        raise OpenAPIParseError("Security schemes must be an object")

    endpoints = []

    for path, path_item in paths.items():
        if not isinstance(path, str) or not isinstance(path_item, dict):
            continue

        path_parameters = path_item.get("parameters", [])

        if not isinstance(path_parameters, list):
            path_parameters = []

        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS:
                continue

            if not isinstance(operation, dict):
                continue

            operation_parameters = operation.get("parameters", [])

            if not isinstance(operation_parameters, list):
                operation_parameters = []

            parameters = merge_parameters(
                path_parameters,
                operation_parameters,
                specification,
            )

            security = operation.get("security", global_security)

            if not isinstance(security, list):
                security = []

            endpoints.append({
                "path": path,
                "method": method.upper(),
                "operation_id": operation.get("operationId"),
                "summary": operation.get("summary"),
                "parameters": parameters,
                "request_body": operation.get("requestBody"),
                "security": security,
                "security_defined": (
                    "security" in operation
                    or "security" in specification
                ),
            })

    return {
        "openapi_version": version,
        "title": info.get("title"),
        "description": info.get("description"),
        "security_schemes": security_schemes,
        "endpoint_count": len(endpoints),
        "endpoints": endpoints,
    }
