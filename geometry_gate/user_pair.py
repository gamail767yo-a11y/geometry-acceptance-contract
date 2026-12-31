"""Read-only local GLB pair acceptance for explicitly selected bounded assets.

This entry point uses the v0.2 parser, metric engine and strict comparison
policy without reusing the v0.2 synthetic receipt clock. Its observations
are actual local byte measurements, never owner approval or certification.
"""
from __future__ import annotations

import argparse
from html import escape
import json
from math import isclose, isfinite
from typing import Any

from . import glb, metrics, policy, selection

INSPECT_SCHEMA = "geometry-gate.user-inspection.v1"
COMPARE_SCHEMA = "geometry-gate.user-comparison.v1"
ERROR_SCHEMA = "geometry-gate.user-input-hold.v1"
MODE = "local_user_selected"


def _boundary_flags() -> dict[str, bool]:
    return {
        "authorized": False,
        "source_authenticated": False,
        "engineering_certified": False,
        "manufacturing_certified": False,
        "independent_witness": False,
    }


class UserPairError(ValueError):
    """Fixed reason code, not an echo of paths or source content."""


def _read_glb(path: str) -> bytes:
    # The v0.2 selection reader accepts only bounded regular files using a
    # no-follow/nonblocking open and immutable snapshot bytes.
    return selection._read(path, selection.MAX_GLB_BYTES)


def _eligible_volume(m: metrics.Metrics) -> float | None:
    """Only a single well-observed indexed closed/oriented component.

    This is the same narrow eligibility class as policy v1, not physical
    solid/union volume, a self-intersection check, or dimensional certification.
    The comparison re-evaluates this independently; the plan never supplies a
    trusted derived metric to the policy.
    """
    defects = (m.boundary_edges, m.non_manifold_edges, m.non_manifold_vertices,
               m.duplicate_faces, m.degenerate_faces, m.inconsistent_orientation_edges)
    net, absolute = m.signed_volume, m.absolute_component_signed_volume_sum
    if (m.components != 1 or m.triangle_count < 4 or m.vertex_count < 4
            or any(defects) or m.volume_status != "observed_signed_only"
            or type(net) not in (int, float) or type(absolute) not in (int, float)
            or not isfinite(net) or not isfinite(absolute)
            or not 0 < absolute <= policy.MAX_VOLUME
            or not isclose(abs(net), absolute, rel_tol=1e-12, abs_tol=0)):
        return None
    return absolute


def inspect_bytes(data: bytes) -> dict[str, Any]:
    """Actual observation, not an acceptance decision. Local-sensitive output.

    Does not emit vertex coordinates, raw GLB JSON, node names or filenames.
    Digests, node indexes and physical quantities remain sensitive local data.
    """
    if type(data) is not bytes or len(data) > selection.MAX_GLB_BYTES:
        raise UserPairError("selected_glb_size_limit")
    report = {"schema": INSPECT_SCHEMA, "mode": MODE, "outcome": "HOLD",
              "acceptance_evaluated": False, "source_sha256": selection.digest(data),
              "size_bytes": len(data), "parser_profile": glb.PARSER_PROFILE,
              "metric_profile": metrics.METRICS_PROFILE, "reason": "unknown",
              "parser_status": None, "metric_status": None, "dimensions_m": None,
              "signed_derived_volume_m3": None, "volume_status": None,
              "volume_reason": None, "topology": None, "nodes": [], **_boundary_flags()}
    parsed = glb.parse_glb(data)
    report.update(parser_status=parsed.status, reason=parsed.reason)
    if parsed.sha256 != report["source_sha256"] or parsed.byte_length != len(data):
        report["reason"] = "parser_binding_mismatch"
        return report
    if parsed.status != "valid":
        return report
    measured = metrics.measure(parsed)
    report.update(metric_status=measured.status, reason=measured.reason)
    if measured.asset_sha256 != report["source_sha256"]:
        report["reason"] = "metric_binding_mismatch"
        return report
    if measured.status != "measured" or measured.summary is None:
        return report
    m = measured.summary
    mesh_by_node = {item.node_index: policy.mesh_fingerprint(item) for item in parsed.instances}
    report.update(outcome="OBSERVED", reason="bounded_static_geometry_measured",
                  dimensions_m=list(m.extents), signed_derived_volume_m3=_eligible_volume(m),
                  volume_status=m.volume_status, volume_reason=m.volume_reason,
                  topology={k: getattr(m, k) for k in (
                      "vertex_count", "referenced_vertices", "triangle_count", "boundary_edges",
                      "non_manifold_edges", "non_manifold_vertices", "duplicate_faces",
                      "degenerate_faces", "inconsistent_orientation_edges", "components")},
                  nodes=[{"node_index": node.node_index, "parent_index": node.parent_index,
                          "mesh_index": node.mesh_index,
                          "mesh_sha256": mesh_by_node.get(node.node_index)} for node in parsed.nodes])
    return report


def inspect_file(path: str) -> dict[str, Any]:
    return inspect_bytes(_read_glb(path))


def plan_preservation(baseline: bytes, candidate: bytes, *, length_m: float = 1e-8,
                      matrix_abs: float = 1e-8, volume_m3: float = 1e-8) -> dict[str, Any]:
    """Produce an explicit preservation intent from the *baseline only*.

    Candidate bytes are hashed, not decoded or used to derive expected values.
    Every baseline node is protected; exact mesh changes are disallowed.
    Caller must review/pin this draft separately; no outcome is evaluated here.
    """
    if type(candidate) is not bytes or len(candidate) > selection.MAX_GLB_BYTES:
        raise UserPairError("selected_glb_size_limit")
    observed = inspect_bytes(baseline)
    dims = observed["dimensions_m"]
    volume = observed["signed_derived_volume_m3"]
    if observed["outcome"] != "OBSERVED":
        raise UserPairError("baseline_geometry_unavailable")
    if volume is None or dims is None:
        raise UserPairError("baseline_volume_ineligible")
    old_hash = selection.digest(baseline)
    new_hash = selection.digest(candidate)
    def side(revision: str, digest: str) -> dict[str, Any]:
        return {"revision_id": revision, "sha256": digest,
                "dimension_bounds_m": [[x, x] for x in dims],
                "volume_bounds_m3": [volume, volume]}
    contract = {"schema": policy.SCHEMA, "units": "metres",
                "baseline": side("selected-baseline", old_hash),
                "candidate": side("selected-candidate", new_hash),
                "tolerance": {"length_m": length_m, "matrix_abs": matrix_abs, "volume_m3": volume_m3},
                "protected_nodes": sorted(node["node_index"] for node in observed["nodes"]),
                "allowed_mesh_changes": []}
    # Apply the same complete strict contract validation as the compare engine.
    policy.contract_fingerprint(contract)
    return contract


def compare_files(contract_path: str, contract_sha256: str, baseline_path: str,
                  candidate_path: str) -> dict[str, Any]:
    """Compare only exact user-pinned immutable inputs, no virtual receipts."""
    contract, baseline, candidate = selection.manual_selection(
        contract_path, contract_sha256, baseline_path, candidate_path)
    report = policy.evaluate_contract(contract, baseline, candidate,
                                     baseline_revision=contract["baseline"]["revision_id"],
                                     candidate_revision=contract["candidate"]["revision_id"])
    expected_fingerprint = policy.contract_fingerprint(contract)
    checks = report.get("checks")
    if (report.get("schema") != policy.PRIVATE_SCHEMA
            or report.get("contract_sha256") != expected_fingerprint
            or type(checks) is not list or not checks
            or any(row.get("status") not in ("PASS", "FAIL", "HOLD") for row in checks)
            or report.get("verdict") != ("HOLD" if any(r["status"] == "HOLD" for r in checks)
                                         else "FAIL" if any(r["status"] == "FAIL" for r in checks) else "PASS")):
        raise UserPairError("comparison_binding_mismatch")
    # Local-only data. Keep only the actual independent numerical observations
    # and decision inventory; legacy fixture mode, synthetic receipt clock and
    # any owner/authentication semantics are deliberately not imported.
    def side(name: str, data: bytes) -> dict[str, Any]:
        src = report[name]
        if src["sha256"] != selection.digest(data) or src["revision_id"] != contract[name]["revision_id"]:
            # Some invalid selections (e.g. empty GLBs) leave the measurement
            # binding unavailable. A held report must remain a HOLD, not a
            # forged successful binding; no partial source identity is added.
            if report["verdict"] != "HOLD":
                raise UserPairError("artifact_binding_mismatch")
        return {"size_bytes": len(data), "sha256": selection.digest(data),
                "measurement_binding_available": (src["sha256"] == selection.digest(data)),
                "dimensions_m": src["dimensions_m"], "dimension_bounds_m": src["dimension_bounds_m"],
                "signed_derived_volume_m3": src["volume_m3"], "volume_bounds_m3": src["volume_bounds_m3"],
                "topology": src["topology"]}
    return {"schema": COMPARE_SCHEMA, "mode": MODE, "verdict": report["verdict"],
            "contract_file_sha256": contract_sha256, "contract_fingerprint": expected_fingerprint,
            "parser_profile": glb.PARSER_PROFILE, "metric_profile": policy.METRIC_PROFILE,
            "baseline": side("baseline", baseline), "candidate": side("candidate", candidate),
            "tolerance": report["tolerance"], "checks": checks,
            "check_counts": {status: sum(r["status"] == status for r in checks)
                             for status in ("PASS", "FAIL", "HOLD")},
            **_boundary_flags()}


def _error(reason: str) -> dict[str, Any]:
    return {"schema": ERROR_SCHEMA, "mode": MODE, "verdict": "HOLD",
            "reason": reason, **_boundary_flags()}


def _text(report: dict[str, Any]) -> str:
    lines = [f"{report['verdict']} — local static GLB comparison",
             "Scope: selected bytes only; not approval, certification or a physical solid-volume test."]
    if "checks" not in report:
        return "\n".join(lines + [f"Reason: {report['reason']}"])
    counts = report["check_counts"]
    lines.append(f"Checks: {counts['PASS']} PASS / {counts['FAIL']} FAIL / {counts['HOLD']} HOLD")
    for key in ("baseline", "candidate"):
        side = report[key]
        d = side["dimensions_m"]
        dims = " × ".join(f"{x:.9g}" for x in d) + " m" if d is not None else "unknown"
        v = side["signed_derived_volume_m3"]
        volume = f"{v:.9g} m³" if v is not None else "unknown"
        lines.append(f"{key.capitalize()}: {dims}; eligible signed-derived volume {volume}")
    for check in report["checks"]:
        if check["status"] != "PASS":
            where = "" if check["node_index"] is None else f" [node {check['node_index']}]"
            lines.append(f"{check['status']}: {check['rule_id']}{where}: {check['reason']}")
    return "\n".join(lines)


def _html(report: dict[str, Any]) -> str:
    """Standalone local comparison page; no scripts, images, or network."""
    def e(value: Any) -> str:
        return escape(str(value), quote=True)
    def quantity(raw: Any, suffix: str) -> str:
        if raw is None:
            return "Unknown"
        return e(" × ".join(f"{v:.9g}" for v in raw) if type(raw) is list else f"{raw:.9g}") + suffix
    status = report["verdict"]
    body = ""
    if "checks" in report:
        cards = []
        for name in ("baseline", "candidate"):
            item = report[name]
            topo = item["topology"]
            triangles = "Unknown" if topo is None else e(topo["triangle_count"])
            boundary = "Unknown" if topo is None else e(topo["boundary_edges"])
            cards.append(f"<section class='card'><h2>{name.title()}</h2><dl>"
                         f"<dt>World dimensions</dt><dd>{quantity(item['dimensions_m'], ' m')}</dd>"
                         f"<dt>Eligible signed-derived volume</dt><dd>{quantity(item['signed_derived_volume_m3'], ' m³')}</dd>"
                         f"<dt>Indexed triangles</dt><dd>{triangles}</dd>"
                         f"<dt>Boundary edges</dt><dd>{boundary}</dd></dl></section>")
        counts = report["check_counts"]
        rows = sorted(report["checks"], key=lambda c: {"FAIL": 0, "HOLD": 1, "PASS": 2}[c["status"]])
        row_html = "".join(f"<tr><td class='{e(r['status'])}'>{e(r['status'])}</td><td>{e(r['rule_id'])}</td>"
                           f"<td>{'—' if r['node_index'] is None else e(r['node_index'])}</td><td>{e(r['reason'])}</td></tr>"
                           for r in rows)
        body = (f"<div class='counts'><span class='PASS'>{counts['PASS']} PASS</span>"
                f"<span class='FAIL'>{counts['FAIL']} FAIL</span><span class='HOLD'>{counts['HOLD']} HOLD</span></div>"
                "<div class='cards'>" + "".join(cards) + "</div>"
                "<section class='card'><h2>Decision inventory</h2><p>Failures and unknowns first. "
                "A held measurement never becomes a pass.</p><div class='table-scroll' tabindex='0' aria-label='Scrollable check inventory'>"
                "<table><thead><tr><th scope='col'>Status</th><th scope='col'>Rule</th><th scope='col'>Node</th>"
                "<th scope='col'>Reason</th></tr></thead><tbody>" + row_html + "</tbody></table></div></section>")
    else:
        body = f"<section class='card'><h2>Selection not established</h2><p>{e(report['reason'])}</p></section>"
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
            "<title>Geometry Acceptance — local pair</title><style>"
            "*{box-sizing:border-box}body{margin:0;background:#f1f5f9;color:#142231;font:16px/1.5 system-ui,sans-serif}"
            "main{max-width:980px;margin:auto;padding:clamp(16px,4vw,36px)}header{border-bottom:1px solid #cad6e0;padding-bottom:16px}"
            "h1{font-size:clamp(1.6rem,4vw,2.4rem);line-height:1.15;margin:6px 0}h2{font-size:1.18rem;margin:0 0 12px}"
            "p{margin:6px 0;color:#43556a}.status{font-size:1.35rem;font-weight:800}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr));gap:12px}"
            ".card{background:white;border:1px solid #d6e0ea;border-radius:12px;padding:18px;margin:12px 0;min-width:0}"
            ".counts{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0;font-weight:750}.PASS{color:#17643e}.FAIL{color:#a12032}.HOLD{color:#865400}"
            "dt{color:#43556a;font-size:.88rem}dd{font-size:1.12rem;font-weight:650;margin:0 0 12px;overflow-wrap:anywhere}dl{margin:0}"
            ".table-scroll{overflow:auto;max-width:100%;margin-top:8px}table{border-collapse:collapse;width:100%;text-align:left}"
            "th,td{padding:10px;border-bottom:1px solid #d6e0ea;overflow-wrap:anywhere;vertical-align:top}th{background:#eaf0f6}"
            ":focus-visible{outline:2px solid #125ba1;outline-offset:3px}footer{margin-top:18px;font-size:.88rem;color:#43556a}"
            "</style></head><body><main><header><p>GEOMETRY ACCEPTANCE · LOCAL USER PAIR</p>"
            f"<h1>Did the export preserve the contract?</h1><p class='status {e(status)}'>{e(status)}</p>"
            "<p>Measured selected bytes — not approval, engineering certification or independent witness.</p></header>"
            + body + "<footer>Local report. Contains asset dimensions and topology; review before sharing. "
            "Signed-derived volume is not physical solid/union volume or a self-intersection test.</footer></main></body></html>")


def _dump(value: dict[str, Any]) -> None:
    print(json.dumps(value, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=True))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest="command", required=True)
    i = commands.add_parser("inspect", help="measure one selected static GLB; no ACCEPT verdict")
    i.add_argument("--glb", required=True)
    plan = commands.add_parser("plan-preservation", help="draft exact preservation contract from baseline only")
    plan.add_argument("--baseline", required=True)
    plan.add_argument("--candidate", required=True)
    plan.add_argument("--length-tolerance-m", type=float, default=1e-8)
    plan.add_argument("--matrix-tolerance-abs", type=float, default=1e-8)
    plan.add_argument("--volume-tolerance-m3", type=float, default=1e-8)
    c = commands.add_parser("compare", help="measure and compare both exact pinned files")
    c.add_argument("--baseline", required=True)
    c.add_argument("--candidate", required=True)
    c.add_argument("--contract", required=True)
    c.add_argument("--contract-sha256", required=True)
    c.add_argument("--format", choices=("json", "text", "html"), default="json")
    args = p.parse_args(argv)
    result_format = getattr(args, "format", "json")
    try:
        if args.command == "inspect":
            report = inspect_file(args.glb)
            _dump(report)
            return 0 if report["outcome"] == "OBSERVED" else 2
        if args.command == "plan-preservation":
            contract = plan_preservation(_read_glb(args.baseline), _read_glb(args.candidate),
                                         length_m=args.length_tolerance_m,
                                         matrix_abs=args.matrix_tolerance_abs,
                                         volume_m3=args.volume_tolerance_m3)
            _dump(contract)
            return 0  # planned, not accepted; no verdict in the contract
        report = compare_files(args.contract, args.contract_sha256, args.baseline, args.candidate)
    except (selection.SelectionError, policy.ContractError, UserPairError) as e:
        report = _error(str(e))
    except (ImportError, ValueError, TypeError, AttributeError, KeyError, OSError, OverflowError, RecursionError):
        report = _error("selected_evidence_unavailable")
    if result_format == "text":
        print(_text(report))
    elif result_format == "html":
        print(_html(report))
    else:
        _dump(report)
    return {"PASS": 0, "FAIL": 1, "HOLD": 2}[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
