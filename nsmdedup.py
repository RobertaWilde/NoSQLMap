#!/usr/bin/python
# NoSQLMap Copyright 2012-2017 NoSQLMap Development team
# See the file 'doc/COPYING' for copying permission

"""Injection point fingerprints and result de-duplication.

The scanner exercises several payloads against the same parameter.  All of
those checks describe one injection point, so results are grouped by a
parameter fingerprint instead of by the (payload specific) request string.

The fingerprint deliberately includes the parameter location and the
occurrence number.  This keeps two parameters with the same name, for example
``/search?id=1&id=2``, as separate injection points.
"""

try:
    from urllib.parse import unquote_plus
except ImportError:
    from urllib import unquote_plus


VULNERABLE = "vulnerable"
POSSIBLE = "possibly vulnerable"


def _split_url(uri):
    if "?" in uri:
        return uri.split("?", 1)
    return uri, ""


def parse_url_parameters(uri, location="query"):
    """Return ``(base, parameters)`` with duplicate names kept in order."""
    base, query = _split_url(uri)
    parameters = []
    occurrences = {}

    if not query:
        return base, parameters

    for raw_index, item in enumerate(query.split("&")):
        if not item:
            continue

        if "=" in item:
            raw_name, raw_value = item.split("=", 1)
        else:
            raw_name, raw_value = item, ""

        name = unquote_plus(raw_name)
        value = unquote_plus(raw_value)
        occurrence = occurrences.get(name, 0)
        occurrences[name] = occurrence + 1
        parameters.append({
            "index": len(parameters),
            "raw_index": raw_index,
            "name": name,
            "value": value,
            "raw_name": raw_name,
            "raw_value": raw_value,
            "location": location,
            "occurrence": occurrence,
        })

    return base, parameters


def parameter_fingerprint(method, base, name, location, occurrence):
    """Build the stable identity of one injectable parameter."""
    return "%s %s [%s] %s#%d" % (
        str(method).upper(),
        base,
        location,
        name,
        int(occurrence),
    )


def make_injection_point(method, base, name, location, occurrence, index):
    point = {
        "method": str(method).upper(),
        "base": base,
        "name": name,
        "location": location,
        "occurrence": int(occurrence),
        "index": int(index),
    }
    point["fingerprint"] = parameter_fingerprint(
        point["method"], base, name, location, occurrence
    )
    return point


def injection_point_from_url(method, uri, index, location="query"):
    """Create a fingerprint for parameter *index* in *uri*."""
    base, parameters = parse_url_parameters(uri, location)
    if index < 0 or index >= len(parameters):
        return None
    item = parameters[index]
    return make_injection_point(
        method,
        base,
        item["name"],
        item["location"],
        item["occurrence"],
        index,
    )


def _request_key(request):
    if isinstance(request, dict):
        return tuple(sorted((str(key), str(value)) for key, value in request.items()))
    return str(request)


def _copy_request(request):
    if isinstance(request, dict):
        return dict((str(key), str(value)) for key, value in request.items())
    return request


class FindingRegistry(object):
    """Collect findings, merging repeated hits for the same injection point."""

    def __init__(self, method=None):
        self.method = method
        self._findings = {}
        self._order = []

    def add(self, point, status, request, test=None, test_name=None,
            payload=None, response_size=None, base_size=None, detail=None):
        if point is None:
            return None

        fingerprint = point["fingerprint"]
        finding = self._findings.get(fingerprint)
        if finding is None:
            finding = {
                "fingerprint": fingerprint,
                "injection_point": dict(point),
                "status": status,
                "representative": request,
                "first_seen": len(self._order),
                "evidence": [],
                "_evidence_keys": set(),
            }
            self._findings[fingerprint] = finding
            self._order.append(fingerprint)
        else:
            if status == VULNERABLE and finding["status"] != VULNERABLE:
                finding["status"] = VULNERABLE
                finding["representative"] = request

        evidence = {
            "status": status,
            "request": _copy_request(request),
            "test": test,
            "test_name": test_name,
            "payload": payload,
            "response_size": response_size,
            "base_size": base_size,
            "detail": detail,
        }
        evidence_key = (_request_key(request), test, test_name)
        if evidence_key not in finding["_evidence_keys"]:
            finding["_evidence_keys"].add(evidence_key)
            finding["evidence"].append(evidence)

        return finding

    def entries(self, status=None):
        findings = [self._findings[key] for key in self._order]
        if status is not None:
            findings = [finding for finding in findings if finding["status"] == status]
        return findings

    def representative_urls(self, status):
        return [finding["representative"] for finding in self.entries(status)]

    def all_evidence(self):
        evidence = []
        for finding in self.entries():
            evidence.extend(finding["evidence"])
        return evidence

    def render_evidence(self):
        lines = []
        for finding in self.entries():
            point = finding["injection_point"]
            lines.append(
                "[%s] %s (location: %s:%s#%d, hits: %d)" % (
                    finding["status"],
                    finding["fingerprint"],
                    point["location"],
                    point["name"],
                    point["occurrence"],
                    len(finding["evidence"]),
                )
            )
            for evidence in finding["evidence"]:
                request = evidence["request"]
                details = []
                if evidence["test"] is not None:
                    details.append("test %s" % evidence["test"])
                if evidence["test_name"]:
                    details.append(str(evidence["test_name"]))
                if evidence["response_size"] is not None:
                    details.append("response size %s" % evidence["response_size"])
                if evidence["base_size"] is not None:
                    details.append("baseline %s" % evidence["base_size"])
                if evidence["detail"]:
                    details.append(str(evidence["detail"]))
                suffix = " | ".join(details)
                if suffix:
                    lines.append("  - %s | %s" % (request, suffix))
                else:
                    lines.append("  - %s" % request)
        return lines


def deduplicate_findings(findings, key_func=None):
    """Merge plain finding dictionaries by fingerprint.

    This helper is intentionally independent of the scanner so callers can
    de-duplicate imported results as well as live scan results.
    """
    if key_func is None:
        key_func = lambda finding: finding["fingerprint"]

    merged = {}
    order = []
    for finding in findings:
        key = key_func(finding)
        existing = merged.get(key)
        if existing is None:
            existing = {
                "fingerprint": key,
                "status": finding.get("status", POSSIBLE),
                "evidence": [],
                "_evidence_keys": set(),
            }
            merged[key] = existing
            order.append(key)
        elif finding.get("status") == VULNERABLE:
            existing["status"] = VULNERABLE

        for evidence in finding.get("evidence", []):
            evidence_key = (
                _request_key(evidence.get("request")),
                evidence.get("test"),
                evidence.get("test_name"),
            )
            if evidence_key not in existing["_evidence_keys"]:
                existing["_evidence_keys"].add(evidence_key)
                existing["evidence"].append(evidence)

    result = [merged[key] for key in order]
    for finding in result:
        del finding["_evidence_keys"]
    return result
