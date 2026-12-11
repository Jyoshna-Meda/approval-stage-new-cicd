import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.approvals import BuildApprovalRecord
from app.models.gitops import AuditLog
from app.models.pipeline import Pipeline, PipelineExecutionRecord
from app.models.subscription import Subscription
from app.models.user import User
from app.security import (
    create_approval_action_token,
    decode_approval_token,
    resolve_approval_subscription,
    revoke_jti,
)
from app.services.instance_resolver import resolve_jenkins_instance
from app.services.jenkins_service import JenkinsClient
from app.services.notification_connector_service import _resolve_jenkins_username

logger = logging.getLogger(__name__)
settings = get_settings()


def _slugify_gate(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", (value or "").strip().lower()).strip("-") or "approval"


def _strip_branch_prefix(value: str) -> str:
    clean = (value or "").strip()
    for prefix in ("refs/heads/", "origin/"):
        if clean.startswith(prefix) and len(clean) > len(prefix):
            clean = clean[len(prefix) :]
    return clean


def _lookup_branch_entry(branch_configs: Dict[str, Any], branch: str) -> Tuple[Optional[str], Dict[str, Any]]:
    if not isinstance(branch_configs, dict) or not branch_configs:
        return None, {}
    raw = (branch or "").strip()
    stripped = _strip_branch_prefix(raw)
    for cand in (raw, stripped):
        if cand and cand in branch_configs and isinstance(branch_configs[cand], dict):
            return cand, branch_configs[cand]
    lower_map = {
        str(k).strip().lower(): (str(k), v)
        for k, v in branch_configs.items()
        if isinstance(v, dict)
    }
    for cand in (raw, stripped):
        if cand and cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None, {}


def _resolve_stages_from_branch_node(
    branch_cfg: Dict[str, Any],
    shared_stages: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    if isinstance(branch_cfg.get("stages"), list) and branch_cfg.get("stages"):
        return branch_cfg["stages"]
    nodes = branch_cfg.get("nodes")
    if isinstance(nodes, list) and nodes:
        shared_by_id = {
            str(st.get("id") or ""): st
            for st in (shared_stages or [])
            if isinstance(st, dict) and st.get("id")
        }
        resolved: List[Dict[str, Any]] = []
        for node in nodes:
            if not isinstance(node, dict) or node.get("enabled") is False:
                continue
            if node.get("kind") == "local" and isinstance(node.get("stage"), dict):
                resolved.append(node["stage"])
            else:
                sh_id = str(node.get("sharedStageId") or "")
                if sh_id and sh_id in shared_by_id:
                    resolved.append(shared_by_id[sh_id])
        if resolved:
            return resolved
    return []


def _timeout_to_minutes(value: Any, unit: str) -> int:
    try:
        num = max(1, int(value))
    except Exception:
        num = 24
    u = (unit or "HOURS").upper()
    if u.startswith("DAY"):
        return num * 1440
    if u.startswith("HOUR"):
        return num * 60
    return num


def _extract_branch_approval_stages(
    pipeline_cfg: Dict[str, Any],
    branch: str,
    branch_cfg_root: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    bcfg_root = branch_cfg_root or {}
    pcfg = pipeline_cfg or {}
    mb = pcfg.get("multibranchConfig") or {}

    merged_branch_configs: Dict[str, Any] = {}
    if isinstance(mb.get("branchConfigs"), dict):
        merged_branch_configs.update(mb["branchConfigs"])
    if isinstance(bcfg_root.get("branchConfigs"), dict):
        merged_branch_configs.update(bcfg_root["branchConfigs"])

    shared_stages = (
        bcfg_root.get("sharedStages")
        or mb.get("sharedStages")
        or []
    )
    _, matched_branch_cfg = _lookup_branch_entry(merged_branch_configs, branch)
    stages = (
        _resolve_stages_from_branch_node(matched_branch_cfg, shared_stages)
        or shared_stages
        or pcfg.get("stages")
        or []
    )
    if not stages and len(merged_branch_configs) == 1:
        only_entry = next(iter(merged_branch_configs.values()))
        if isinstance(only_entry, dict):
            stages = _resolve_stages_from_branch_node(only_entry, shared_stages)

    out: List[Dict[str, Any]] = []
    for st in stages:
        if not isinstance(st, dict):
            continue
        for s in st.get("steps") or []:
            if not isinstance(s, dict):
                continue
            if s.get("enabled") is not False and s.get("type") in (
                "ManualApproval",
                "EnvironmentApproval",
                "DeploymentApproval",
            ):
                c = s.get("config") or {}
                details_raw = c.get("approverDetails") or []
                detail_map: Dict[str, Dict[str, Any]] = {}
                for item in details_raw:
                    if isinstance(item, dict):
                        for k in (
                            item.get("jenkinsUsername"),
                            item.get("username"),
                            item.get("fullName"),
                            item.get("name"),
                            item.get("email"),
                            item.get("userId"),
                            item.get("user_id"),
                        ):
                            if k:
                                detail_map[str(k)] = item
                                detail_map[str(k).lower()] = item
                approvers: List[Dict[str, Any]] = []
                for raw in (c.get("approvers") or []):
                    token = str(raw or "").strip()
                    if not token:
                        continue
                    detail = detail_map.get(token) or detail_map.get(token.lower()) or {}
                    j_info = _resolve_jenkins_username(token, detail_map)
                    j_user = j_info.get("jenkins_username") if isinstance(j_info, dict) else str(j_info)
                    approvers.append(
                        {
                            "user_id": detail.get("userId") or detail.get("user_id"),
                            "username": detail.get("username") or token,
                            "full_name": detail.get("fullName") or detail.get("name"),
                            "email": detail.get("email"),
                            "jenkins_username": j_user,
                        }
                    )
                channel = (c.get("approvalChannel") or "email").lower()
                approval_name = c.get("approvalName") or s.get("name") or st.get("name") or "Manual Approval"
                out.append(
                    {
                        "stage_name": st.get("name") or s.get("name") or "Approval",
                        "step_name": s.get("name") or approval_name,
                        "approval_name": approval_name,
                        "approval_message": c.get("approvalMessage") or f"Approve {approval_name}?",
                        "access_mode": c.get("accessMode") or "native_jenkins",
                        "approval_channel": channel,
                        "approval_policy": c.get("approvalPolicy")
                        or ("MinimumN" if int(c.get("minApprovals") or 1) > 1 else "Any"),
                        "min_approvals": max(1, int(c.get("minApprovals") or 1)),
                        "authorized_approvers": approvers,
                        "rejection_strategy": c.get("rejectionStrategy") or "Abort",
                        "timeout_behavior": c.get("timeoutBehavior") or "Abort",
                        "timeout_minutes": _timeout_to_minutes(
                            c.get("timeoutValue") or 24,
                            c.get("timeoutUnit") or "HOURS",
                        ),
                    }
                )
    return out


def to_approval_response(rec: BuildApprovalRecord) -> Dict[str, Any]:
    approved_count = sum(1 for a in (rec.approvals_json or []) if a.get("decision") == "approved")
    total_authorized = len(rec.authorized_approvers_json or [])
    required = (
        total_authorized if rec.approval_policy == "All" and total_authorized > 0 else max(1, rec.min_approvals)
    )
    return {
        "id": rec.id,
        "subscription_id": rec.subscription_id,
        "pipeline_id": rec.pipeline_id,
        "branch": rec.branch,
        "build_number": rec.build_number,
        "stage_name": rec.stage_name,
        "approval_name": rec.approval_name,
        "jenkins_input_id": rec.jenkins_input_id,
        "access_mode": rec.access_mode,
        "approval_channel": rec.approval_channel,
        "approval_policy": rec.approval_policy,
        "min_approvals": rec.min_approvals,
        "required_approvals": required,
        "approved_count": approved_count,
        "authorized_approvers": rec.authorized_approvers_json or [],
        "approvals": rec.approvals_json or [],
        "notification_status": rec.notification_status_json or {},
        "rejection_strategy": rec.rejection_strategy,
        "timeout_behavior": rec.timeout_behavior,
        "timeout_minutes": rec.timeout_minutes,
        "status": rec.status,
        "jenkins_proceed_url": rec.jenkins_proceed_url,
        "jenkins_abort_url": rec.jenkins_abort_url,
        "decided_by": rec.decided_by,
        "decided_at": rec.decided_at.isoformat() if rec.decided_at else None,
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
        "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
    }


def _match_pending_input_for_gate(
    gate: Dict[str, Any],
    wf_st: Optional[Dict[str, Any]],
    pending_inputs: List[Dict[str, Any]],
    wf_stages: Dict[str, Dict[str, Any]],
    total_gates: int,
) -> Optional[Dict[str, Any]]:
    valid_inputs = [inp for inp in pending_inputs if isinstance(inp, dict)]
    if not valid_inputs:
        return None
    if wf_st is not None:
        st_status = str(wf_st.get("status") or "").upper()
        if st_status not in ("PAUSED_PENDING_INPUT", "IN_PROGRESS"):
            return None

    gate_msgs = {
        str(gate.get("approval_message") or "").strip().lower(),
        str(gate.get("approval_name") or "").strip().lower(),
        str(gate.get("stage_name") or "").strip().lower(),
        str(gate.get("step_name") or "").strip().lower(),
    } - {""}
    for inp in valid_inputs:
        msg = str(inp.get("message") or "").strip().lower()
        inp_stage = str(inp.get("stage") or "").strip().lower()
        if (msg and msg in gate_msgs) or (inp_stage and inp_stage in gate_msgs):
            return inp

    if wf_st is not None and str(wf_st.get("status") or "").upper() in ("PAUSED_PENDING_INPUT", "IN_PROGRESS"):
        return valid_inputs[0]
    if wf_st is None and total_gates == 1 and len(valid_inputs) == 1:
        return valid_inputs[0]
    if wf_st is None and not wf_stages and total_gates == 1:
        return valid_inputs[0]
    return None


def _compute_gate_expiry(
    rec: BuildApprovalRecord,
    wf_st: Optional[Dict[str, Any]] = None,
    build_details: Optional[Dict[str, Any]] = None,
) -> Tuple[datetime, bool]:
    anchor: Optional[datetime] = None
    if isinstance(wf_st, dict) and wf_st.get("startTimeMillis"):
        try:
            anchor = datetime.fromtimestamp(float(wf_st["startTimeMillis"]) / 1000.0, tz=timezone.utc)
        except Exception:
            anchor = None
    if anchor is None and isinstance(build_details, dict) and build_details.get("timestamp"):
        try:
            anchor = datetime.fromtimestamp(float(build_details["timestamp"]) / 1000.0, tz=timezone.utc)
        except Exception:
            anchor = None
    if anchor is None:
        anchor = rec.created_at or datetime.now(timezone.utc)
        if anchor.tzinfo is None:
            anchor = anchor.replace(tzinfo=timezone.utc)

    gate_ttl = max(1, int(rec.timeout_minutes or 1440))
    cfg_ttl = int(getattr(settings, "APPROVAL_LINK_EXPIRE_MINUTES", 1440) or 1440)
    effective_minutes = min(gate_ttl, max(1, cfg_ttl)) if cfg_ttl > 0 else gate_ttl
    expires_at = anchor + timedelta(minutes=effective_minutes)
    now = datetime.now(timezone.utc)
    return expires_at, now > expires_at


def _resolve_target_branch(
    db: Session,
    sub_id: str,
    pipeline: Pipeline,
    build_number: int,
    branch: Optional[str],
) -> str:
    bcfg_root = pipeline.branch_configuration or {}
    pcfg = pipeline.pipeline_configuration or {}
    mb = pcfg.get("multibranchConfig") or {}

    raw = (branch or "").strip()
    if raw.lower() in ("null", "none", "undefined"):
        raw = ""
    stripped = _strip_branch_prefix(raw)

    known_branches: List[str] = []
    for candidate_list in (
        bcfg_root.get("selectedBranches") or [],
        list((bcfg_root.get("branchConfigs") or {}).keys()),
        mb.get("selectedBranches") or [],
        list((mb.get("branchConfigs") or {}).keys()),
        [
            bcfg_root.get("branch"),
            pcfg.get("singleBranch"),
            (pcfg.get("singleBranchRepo") or {}).get("branch"),
        ],
    ):
        for b in candidate_list:
            b_str = str(b or "").strip()
            if b_str and b_str not in known_branches:
                known_branches.append(b_str)

    if raw:
        if raw in known_branches:
            return raw
        if stripped in known_branches:
            return stripped
        known_lower = {kb.lower(): kb for kb in known_branches}
        if raw.lower() in known_lower:
            return known_lower[raw.lower()]
        if stripped.lower() in known_lower:
            return known_lower[stripped.lower()]

    # Check if an existing BuildApprovalRecord or PipelineExecutionRecord exists for this build
    existing_build_rows = (
        db.query(BuildApprovalRecord)
        .filter(
            BuildApprovalRecord.subscription_id == sub_id,
            BuildApprovalRecord.pipeline_id == pipeline.id,
            BuildApprovalRecord.build_number == build_number,
        )
        .all()
    )
    if existing_build_rows:
        if not raw:
            return existing_build_rows[0].branch
        for row in existing_build_rows:
            rb = (row.branch or "").strip()
            if rb == raw or rb == stripped or _strip_branch_prefix(rb).lower() == stripped.lower():
                return rb

    exec_row = (
        db.query(PipelineExecutionRecord)
        .filter(
            PipelineExecutionRecord.subscription_id == sub_id,
            PipelineExecutionRecord.pipeline_id == pipeline.id,
            PipelineExecutionRecord.build_number == build_number,
        )
        .order_by(PipelineExecutionRecord.started_at.desc())
        .first()
    )
    if exec_row and exec_row.branch:
        eb = exec_row.branch.strip()
        if not raw or eb == raw or eb == stripped or _strip_branch_prefix(eb).lower() == stripped.lower():
            return eb

    if stripped:
        return stripped
    return known_branches[0] if known_branches else "main"


def _lookup_wf_stage(wf_stages: Dict[str, Dict[str, Any]], stage_name: str) -> Optional[Dict[str, Any]]:
    if stage_name in wf_stages:
        return wf_stages[stage_name]
    lower_target = stage_name.strip().lower()
    for key, val in wf_stages.items():
        if key.strip().lower() == lower_target:
            return val
    return None


def _sync_build_approvals_internal(
    db: Session,
    sub: Subscription,
    pipeline_id: str,
    build_number: int,
    branch: Optional[str] = None,
) -> Tuple[Pipeline, str, List[BuildApprovalRecord], Dict[str, Dict[str, Any]], Dict[str, Any]]:
    pipeline = (
        db.query(Pipeline)
        .filter(Pipeline.id == pipeline_id, Pipeline.subscription_id == sub.id)
        .first()
    )
    if not pipeline:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pipeline not found.")

    is_mb = pipeline.pipeline_type == "Multibranch"
    target_branch = _resolve_target_branch(db, sub.id, pipeline, build_number, branch)
    configured_gates = _extract_branch_approval_stages(
        pipeline.pipeline_configuration or {},
        target_branch,
        branch_cfg_root=pipeline.branch_configuration or {},
    )

    pending_inputs: List[Dict[str, Any]] = []
    build_details: Dict[str, Any] = {}
    client: Optional[JenkinsClient] = None
    try:
        j_cfg = resolve_jenkins_instance(db, sub.id, expected_instance_id=pipeline.jenkins_instance_id)
        client = JenkinsClient(j_cfg)
    except Exception as exc:
        logger.warning("Unable to resolve Jenkins instance for pipeline %s: %s", pipeline.id, exc)

    if client is not None:
        try:
            pending_inputs = client.get_pending_input_actions(
                pipeline.jenkins_job_path, build_number, branch=target_branch, is_multibranch=is_mb
            )
        except Exception as exc:
            logger.warning(
                "Jenkins pendingInputActions lookup failed for %s#%s (%s): %s",
                pipeline.jenkins_job_path,
                build_number,
                target_branch,
                exc,
            )
        try:
            build_details = client.get_build_details(
                pipeline.jenkins_job_path, build_number, branch=target_branch, is_multibranch=is_mb
            )
        except Exception as exc:
            logger.warning(
                "Jenkins get_build_details lookup failed for %s#%s (%s): %s",
                pipeline.jenkins_job_path,
                build_number,
                target_branch,
                exc,
            )

    wf_stages = {
        str(st.get("name") or ""): st
        for st in (build_details.get("wfapi_stages") or [])
        if isinstance(st, dict)
    }
    build_result = str(build_details.get("result") or "").upper()
    is_building = bool(build_details.get("building", False))

    existing_rows = (
        db.query(BuildApprovalRecord)
        .filter(
            BuildApprovalRecord.subscription_id == sub.id,
            BuildApprovalRecord.pipeline_id == pipeline.id,
            BuildApprovalRecord.branch == target_branch,
            BuildApprovalRecord.build_number == build_number,
        )
        .all()
    )
    by_stage = {r.stage_name: r for r in existing_rows}
    by_stage_lower = {r.stage_name.strip().lower(): r for r in existing_rows}

    for gate in configured_gates:
        st_name = gate["stage_name"]
        wf_st = _lookup_wf_stage(wf_stages, st_name)
        matched_input = _match_pending_input_for_gate(
            gate=gate,
            wf_st=wf_st,
            pending_inputs=pending_inputs,
            wf_stages=wf_stages,
            total_gates=len(configured_gates),
        )

        rec = by_stage.get(st_name) or by_stage_lower.get(st_name.strip().lower())
        if not rec:
            wf_status = str((wf_st or {}).get("status") or "").upper()
            if matched_input or wf_status == "PAUSED_PENDING_INPUT":
                initial_status = "WaitingApproval"
            elif wf_status == "SUCCESS":
                initial_status = "Approved"
            elif wf_status == "FAILED":
                initial_status = "Rejected"
            elif wf_status == "ABORTED":
                initial_status = "Aborted"
            elif not is_building and build_result == "ABORTED":
                initial_status = "Aborted"
            elif not is_building and build_result == "FAILURE":
                initial_status = "Rejected"
            else:
                initial_status = "Pending"

            rec = BuildApprovalRecord(
                subscription_id=sub.id,
                pipeline_id=pipeline.id,
                branch=target_branch,
                build_number=build_number,
                stage_name=st_name,
                approval_name=gate["approval_name"],
                access_mode=gate["access_mode"],
                approval_channel=gate["approval_channel"],
                approval_policy=gate["approval_policy"],
                min_approvals=gate["min_approvals"],
                authorized_approvers_json=gate["authorized_approvers"],
                approvals_json=[],
                notification_status_json={
                    "email": "Sent" if gate["approval_channel"] in ("email", "both") else "Disabled",
                    "teams": "Sent" if gate["approval_channel"] in ("teams", "both") else "Disabled",
                },
                rejection_strategy=gate["rejection_strategy"],
                timeout_behavior=gate["timeout_behavior"],
                timeout_minutes=gate["timeout_minutes"],
                status=initial_status,
            )
            db.add(rec)
            by_stage[st_name] = rec
            by_stage_lower[st_name.strip().lower()] = rec

        if rec:
            if matched_input and (wf_st is None or wf_st.get("status") in ("PAUSED_PENDING_INPUT", "IN_PROGRESS")):
                rec.jenkins_input_id = str(matched_input.get("id") or "") or rec.jenkins_input_id
                rec.jenkins_proceed_url = str(matched_input.get("proceedUrl") or "") or rec.jenkins_proceed_url
                rec.jenkins_abort_url = str(matched_input.get("abortUrl") or "") or rec.jenkins_abort_url
                if rec.status not in ("Approved", "Rejected", "Expired", "TimedOut"):
                    rec.status = "WaitingApproval"
            elif wf_st and wf_st.get("status") == "SUCCESS" and rec.status in ("WaitingApproval", "Pending"):
                rec.status = "Approved"
                rec.decided_at = rec.decided_at or datetime.now(timezone.utc)
            elif not is_building and build_result in ("ABORTED", "FAILURE") and rec.status in ("WaitingApproval", "Pending"):
                rec.status = "Aborted" if build_result == "ABORTED" else "Rejected"
                rec.decided_at = rec.decided_at or datetime.now(timezone.utc)

            if rec.status == "WaitingApproval":
                _, is_expired = _compute_gate_expiry(rec, wf_st=wf_st, build_details=build_details)
                if is_expired:
                    rec.status = "Expired"
                    rec.decided_at = rec.decided_at or datetime.now(timezone.utc)

    # Also expose any Jenkins pendingInputAction whose stage wasn't explicitly matched
    if pending_inputs and not any(r.status == "WaitingApproval" for r in by_stage.values()):
        unmatched = [
            inp
            for inp in pending_inputs
            if isinstance(inp, dict)
            and str(inp.get("id") or "") not in {r.jenkins_input_id for r in by_stage.values() if r.jenkins_input_id}
        ]
        if unmatched and not by_stage:
            inp = unmatched[0]
            paused_wf = next(
                (
                    st_name
                    for st_name, st_obj in wf_stages.items()
                    if str(st_obj.get("status") or "").upper() == "PAUSED_PENDING_INPUT"
                ),
                None,
            )
            fallback_stage = str(inp.get("stage") or paused_wf or "Manual Approval")
            rec = BuildApprovalRecord(
                subscription_id=sub.id,
                pipeline_id=pipeline.id,
                branch=target_branch,
                build_number=build_number,
                stage_name=fallback_stage,
                approval_name=str(inp.get("message") or fallback_stage),
                jenkins_input_id=str(inp.get("id") or ""),
                jenkins_proceed_url=str(inp.get("proceedUrl") or ""),
                jenkins_abort_url=str(inp.get("abortUrl") or ""),
                status="WaitingApproval",
            )
            db.add(rec)
            by_stage[fallback_stage] = rec

    db.commit()
    rows = (
        db.query(BuildApprovalRecord)
        .filter(
            BuildApprovalRecord.subscription_id == sub.id,
            BuildApprovalRecord.pipeline_id == pipeline.id,
            BuildApprovalRecord.branch == target_branch,
            BuildApprovalRecord.build_number == build_number,
        )
        .order_by(BuildApprovalRecord.created_at.asc())
        .all()
    )
    return pipeline, target_branch, rows, wf_stages, build_details


def sync_and_list_build_approvals(
    db: Session,
    sub: Subscription,
    pipeline_id: str,
    build_number: int,
    branch: Optional[str] = None,
) -> List[Dict[str, Any]]:
    _, _, rows, _, _ = _sync_build_approvals_internal(db, sub, pipeline_id, build_number, branch=branch)
    return [to_approval_response(r) for r in rows]


def _user_is_authorized_approver(user: User, authorized_list: List[Any]) -> bool:
    if not authorized_list:
        return True
    if user.role == "admin":
        return True
    resolved_info = _resolve_jenkins_username(user.username or "", {})
    resolved_j_user = (
        resolved_info.get("jenkins_username", "")
        if isinstance(resolved_info, dict)
        else str(resolved_info or "")
    )
    user_keys = {
        k
        for k in (
            (user.id or "").lower(),
            (user.username or "").lower(),
            (user.email or "").lower(),
            resolved_j_user.lower(),
        )
        if k
    }
    for entry in authorized_list:
        if isinstance(entry, str):
            entry_keys = {entry.strip().lower()} if entry.strip() else set()
        elif isinstance(entry, dict):
            entry_keys = {
                str(entry.get("user_id") or "").lower(),
                str(entry.get("username") or "").lower(),
                str(entry.get("email") or "").lower(),
                str(entry.get("jenkins_username") or "").lower(),
            }
        else:
            entry_keys = set()
        if user_keys & {k for k in entry_keys if k}:
            return True
    return False


def _find_target_gate(
    rows: List[BuildApprovalRecord],
    stage_name: Optional[str] = None,
    gate_slug: Optional[str] = None,
    allow_single_fallback: bool = False,
) -> Optional[BuildApprovalRecord]:
    if not rows:
        return None
    if stage_name:
        target_norm = stage_name.strip().lower()
        for r in rows:
            if (r.stage_name or "").strip().lower() == target_norm or (r.approval_name or "").strip().lower() == target_norm:
                return r
        target_slug = _slugify_gate(stage_name)
        for r in rows:
            if _slugify_gate(r.stage_name) == target_slug or _slugify_gate(r.approval_name) == target_slug:
                return r
    if gate_slug:
        g_norm = _slugify_gate(gate_slug)
        for r in rows:
            if _slugify_gate(r.approval_name) == g_norm or _slugify_gate(r.stage_name) == g_norm:
                return r
    if not stage_name and not gate_slug:
        waiting = [r for r in rows if r.status == "WaitingApproval"]
        return waiting[0] if waiting else rows[0]
    if allow_single_fallback and len(rows) == 1:
        return rows[0]
    if len(rows) == 1 and (rows[0].stage_name or "").strip().lower() == "manual approval":
        return rows[0]
    return None


def _update_execution_status_after_decision(
    db: Session,
    sub_id: str,
    pipeline_id: str,
    branch: str,
    build_number: int,
    gate_status: str,
    rejection_strategy: str,
    now: datetime,
) -> None:
    exec_rows = (
        db.query(PipelineExecutionRecord)
        .filter(
            PipelineExecutionRecord.subscription_id == sub_id,
            PipelineExecutionRecord.pipeline_id == pipeline_id,
            PipelineExecutionRecord.branch == branch,
            PipelineExecutionRecord.build_number == build_number,
        )
        .all()
    )
    for exec_rec in exec_rows:
        if gate_status == "Approved":
            exec_rec.status = "Running"
        elif gate_status == "Rejected":
            exec_rec.status = "Failed" if rejection_strategy == "Fail" else "Aborted"
            exec_rec.ended_at = exec_rec.ended_at or now


def decide_build_approval(
    db: Session,
    sub: Subscription,
    user: User,
    pipeline_id: str,
    build_number: int,
    approved: bool,
    branch: Optional[str] = None,
    stage_name: Optional[str] = None,
    comment: str = "",
) -> Dict[str, Any]:
    pipeline, target_branch, rows, wf_stages, build_details = _sync_build_approvals_internal(
        db, sub, pipeline_id, build_number, branch=branch
    )
    is_mb = pipeline.pipeline_type == "Multibranch"
    rec = _find_target_gate(rows, stage_name=stage_name, allow_single_fallback=(len(rows) == 1))
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval gate not found for this build.")

    wf_st = _lookup_wf_stage(wf_stages, rec.stage_name)
    _, is_expired = _compute_gate_expiry(rec, wf_st=wf_st, build_details=build_details)
    if is_expired and rec.status == "WaitingApproval":
        rec.status = "Expired"
        rec.decided_at = rec.decided_at or datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="This approval gate has expired and can no longer be approved.",
        )

    if rec.status in ("Expired", "TimedOut"):
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail=f"Approval gate is '{rec.status}' and can no longer accept decisions.",
        )

    if rec.status != "WaitingApproval":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval gate is already in '{rec.status}' state.",
        )

    if not _user_is_authorized_approver(user, rec.authorized_approvers_json or []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not an authorized approver for this gate.",
        )

    now = datetime.now(timezone.utc)
    approvals = list(rec.approvals_json or [])
    already_voted = any(
        a.get("user_id") == user.id or a.get("username") == user.username for a in approvals
    )
    if already_voted:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You have already submitted a decision for this approval gate.",
        )

    approvals.append(
        {
            "user_id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "decision": "approved" if approved else "rejected",
            "comment": (comment or "").strip(),
            "decided_at": now.isoformat(),
        }
    )
    rec.approvals_json = approvals

    quorum_met = False
    if not approved:
        rec.status = "Rejected"
        rec.decided_by = user.username
        rec.decided_at = now
    else:
        approved_count = sum(1 for a in approvals if a.get("decision") == "approved")
        total_authorized = len(rec.authorized_approvers_json or [])
        if rec.approval_policy == "All" and total_authorized > 0:
            required = total_authorized
        elif rec.approval_policy == "MinimumN":
            required = max(1, rec.min_approvals)
        else:
            required = 1
        if approved_count >= required:
            quorum_met = True
            rec.status = "Approved"
            rec.decided_by = user.username
            rec.decided_at = now

    if not approved or quorum_met:
        input_id = rec.jenkins_input_id
        try:
            j_cfg = resolve_jenkins_instance(db, sub.id, expected_instance_id=pipeline.jenkins_instance_id)
            client = JenkinsClient(j_cfg)
            if not input_id:
                pending = client.get_pending_input_actions(
                    pipeline.jenkins_job_path, build_number, branch=target_branch, is_multibranch=is_mb
                )
                matched_inp = _match_pending_input_for_gate(
                    gate={"stage_name": rec.stage_name, "approval_name": rec.approval_name},
                    wf_st=wf_st,
                    pending_inputs=pending,
                    wf_stages=wf_stages,
                    total_gates=max(1, len(rows)),
                )
                if matched_inp:
                    input_id = str(matched_inp.get("id") or "")
                elif pending and len(pending) == 1:
                    input_id = str(pending[0].get("id") or "")
            if not input_id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Jenkins build is not currently waiting on an active input step for this stage.",
                )
            client.submit_input_action(
                pipeline.jenkins_job_path,
                build_number,
                input_id=input_id,
                proceed=approved,
                branch=target_branch,
                is_multibranch=is_mb,
            )
        except HTTPException:
            db.rollback()
            raise
        except Exception as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to submit Jenkins input gate decision: {exc}",
            )

        _update_execution_status_after_decision(
            db=db,
            sub_id=sub.id,
            pipeline_id=pipeline.id,
            branch=target_branch,
            build_number=build_number,
            gate_status=rec.status,
            rejection_strategy=rec.rejection_strategy,
            now=now,
        )

    db.add(
        AuditLog(
            subscription_id=sub.id,
            user_id=user.id,
            actor=user.username,
            category="PipelineApproval",
            action=f"{'Approved' if approved else 'Rejected'} stage '{rec.stage_name}' on build #{build_number}",
            target=f"{pipeline.identifier}@{target_branch}#{build_number}",
            outcome="Allowed",
            details=comment or f"Policy={rec.approval_policy}, Status={rec.status}",
        )
    )
    db.commit()
    db.refresh(rec)
    return to_approval_response(rec)


def _format_public_review_payload(
    pipeline: Pipeline,
    rec: BuildApprovalRecord,
    user: User,
    expires_at: datetime,
    is_expired: bool,
    approval_token: Optional[str],
) -> Dict[str, Any]:
    approved_count = sum(1 for a in (rec.approvals_json or []) if a.get("decision") == "approved")
    total_authorized = len(rec.authorized_approvers_json or [])
    required = (
        total_authorized if rec.approval_policy == "All" and total_authorized > 0 else max(1, rec.min_approvals)
    )
    already_decided = any(
        a.get("user_id") == user.id or a.get("username") == user.username
        for a in (rec.approvals_json or [])
    )
    is_authorized = _user_is_authorized_approver(user, rec.authorized_approvers_json or [])
    can_act = (
        rec.status == "WaitingApproval"
        and not is_expired
        and is_authorized
        and not already_decided
    )
    denial_reason: Optional[str] = None
    if not is_authorized:
        denial_reason = "You are not an authorized approver for this approval stage."
    elif already_decided:
        denial_reason = "You have already submitted your decision for this approval stage."
    elif is_expired or rec.status in ("Expired", "TimedOut"):
        denial_reason = "This approval link has expired."
    elif rec.status == "Pending":
        denial_reason = (
            "This approval stage is pending in Jenkins and not yet waiting on the interactive approval step. "
            "Click Refresh Status once Jenkins reaches this stage."
        )
    elif rec.status != "WaitingApproval":
        denial_reason = f"This approval stage is already '{rec.status}'."

    return {
        "id": rec.id,
        "pipeline_id": pipeline.id,
        "pipeline_name": pipeline.pipeline_name,
        "pipeline_type": pipeline.pipeline_type,
        "branch": rec.branch,
        "build_number": rec.build_number,
        "stage_name": rec.stage_name,
        "approval_name": rec.approval_name,
        "status": "Expired" if is_expired and rec.status == "WaitingApproval" else rec.status,
        "approval_policy": rec.approval_policy,
        "min_approvals": rec.min_approvals,
        "required_approvals": required,
        "approved_count": approved_count,
        "authorized_approvers": [
            {
                "username": a.get("username") if isinstance(a, dict) else str(a),
                "full_name": a.get("full_name") if isinstance(a, dict) else None,
                "jenkins_username": a.get("jenkins_username") if isinstance(a, dict) else str(a),
            }
            for a in (rec.authorized_approvers_json or [])
        ],
        "approvals": rec.approvals_json or [],
        "decided_by": rec.decided_by,
        "decided_at": rec.decided_at.isoformat() if rec.decided_at else None,
        "expires_at": expires_at.isoformat(),
        "is_expired": is_expired or rec.status in ("Expired", "TimedOut"),
        "already_decided": already_decided,
        "can_approve": can_act,
        "can_reject": can_act,
        "denial_reason": denial_reason,
        "approval_token": approval_token if can_act else None,
    }


def get_approval_review_context(
    db: Session,
    user: User,
    *,
    token: Optional[str] = None,
    pipeline_id: Optional[str] = None,
    branch: Optional[str] = None,
    build_number: Optional[int] = None,
    stage: Optional[str] = None,
    gate: Optional[str] = None,
) -> Dict[str, Any]:
    expected_sub_id: Optional[str] = None
    if token:
        payload = decode_approval_token(token, expected_typ="approval_link")
        pipeline_id = str(payload.get("pipeline_id") or "")
        branch = str(payload.get("branch") or "") or None
        build_number = int(payload.get("build_number") or 0)
        stage = str(payload.get("stage_name") or "") or stage
        expected_sub_id = str(payload.get("subscription_id") or "")

    if not pipeline_id or not build_number or build_number < 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing pipeline or build_number in approval link.",
        )

    sub = resolve_approval_subscription(db, user, pipeline_id)
    if expected_sub_id and sub.id != expected_sub_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval gate not found.")

    clean_branch = (branch or "").strip()
    if clean_branch.lower() in ("", "null", "none", "undefined"):
        clean_branch = ""

    pipeline, _, rows, wf_stages, build_details = _sync_build_approvals_internal(
        db, sub, pipeline_id, build_number, branch=clean_branch or None
    )
    rec = _find_target_gate(
        rows,
        stage_name=stage,
        gate_slug=gate,
        allow_single_fallback=(len(rows) == 1),
    )
    if not rec:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval gate not found for this pipeline build and stage.",
        )

    wf_st = _lookup_wf_stage(wf_stages, rec.stage_name)
    expires_at, is_expired = _compute_gate_expiry(rec, wf_st=wf_st, build_details=build_details)
    if is_expired and rec.status == "WaitingApproval":
        rec.status = "Expired"
        rec.decided_at = rec.decided_at or datetime.now(timezone.utc)
        db.commit()
        db.refresh(rec)

    already_decided = any(
        a.get("user_id") == user.id or a.get("username") == user.username
        for a in (rec.approvals_json or [])
    )
    is_authorized = _user_is_authorized_approver(user, rec.authorized_approvers_json or [])

    action_token: Optional[str] = None
    if rec.status == "WaitingApproval" and not is_expired and is_authorized and not already_decided:
        remaining_secs = max(60, int((expires_at - datetime.now(timezone.utc)).total_seconds()))
        action_token, _, _ = create_approval_action_token(
            user_id=user.id,
            subscription_id=sub.id,
            pipeline_id=pipeline.id,
            branch=rec.branch,
            build_number=rec.build_number,
            stage_name=rec.stage_name,
            jenkins_input_id=rec.jenkins_input_id,
            ttl_seconds=min(900, remaining_secs),
        )

    return _format_public_review_payload(
        pipeline=pipeline,
        rec=rec,
        user=user,
        expires_at=expires_at,
        is_expired=is_expired,
        approval_token=action_token,
    )


def submit_approval_review_decision(
    db: Session,
    user: User,
    *,
    approval_token: str,
    decision: str,
    comment: str = "",
) -> Dict[str, Any]:
    payload = decode_approval_token(approval_token, expected_typ="approval_action")
    if payload.get("sub") != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Approval token does not match the signed-in user.",
        )

    pipeline_id = str(payload.get("pipeline_id") or "")
    branch = str(payload.get("branch") or "")
    build_number = int(payload.get("build_number") or 0)
    stage_name = str(payload.get("stage_name") or "")
    sub = resolve_approval_subscription(db, user, pipeline_id)
    if sub.id != payload.get("subscription_id"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant mismatch for approval token.")

    approved = decision == "approve"
    decide_build_approval(
        db=db,
        sub=sub,
        user=user,
        pipeline_id=pipeline_id,
        build_number=build_number,
        approved=approved,
        branch=branch,
        stage_name=stage_name,
        comment=comment,
    )
    revoke_jti(str(payload.get("jti") or ""), payload.get("exp"))

    pipeline, _, rows, wf_stages, build_details = _sync_build_approvals_internal(
        db, sub, pipeline_id, build_number, branch=branch
    )
    rec = _find_target_gate(rows, stage_name=stage_name, allow_single_fallback=(len(rows) == 1))
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval gate not found.")
    wf_st = _lookup_wf_stage(wf_stages, rec.stage_name)
    expires_at, is_expired = _compute_gate_expiry(rec, wf_st=wf_st, build_details=build_details)
    return _format_public_review_payload(
        pipeline=pipeline,
        rec=rec,
        user=user,
        expires_at=expires_at,
        is_expired=is_expired,
        approval_token=None,
    )


def list_pending_workspace_approvals(db: Session, sub: Subscription) -> List[Dict[str, Any]]:
    rows = (
        db.query(BuildApprovalRecord)
        .filter(
            BuildApprovalRecord.subscription_id == sub.id,
            BuildApprovalRecord.status == "WaitingApproval",
        )
        .order_by(BuildApprovalRecord.created_at.desc())
        .limit(50)
        .all()
    )
    return [to_approval_response(r) for r in rows]

