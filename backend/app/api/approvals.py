from typing import Literal, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.subscription import Subscription
from app.models.user import User
from app.security import (
    get_current_user,
    require_active_subscription,
    resolve_approval_subscription,
)
from app.services.approval_service import (
    decide_build_approval,
    get_approval_review_context,
    list_pending_workspace_approvals,
    submit_approval_review_decision,
    sync_and_list_build_approvals,
)

router = APIRouter(tags=["Pipeline Approvals"])


class ApprovalDecisionBody(BaseModel):
    stage_name: Optional[str] = None
    comment: str = ""


class ApprovalReviewDecisionBody(BaseModel):
    approval_token: str
    decision: Literal["approve", "reject"]
    comment: str = ""


@router.get("/api/workspace/users")
def list_workspace_users(
    sub: Subscription = Depends(require_active_subscription),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from app.services.notification_connector_service import _resolve_jenkins_username

    users = (
        db.query(User)
        .filter(User.is_active == True)  # noqa: E712
        .order_by(User.username.asc())
        .all()
    )
    scoped = [
        u
        for u in users
        if u.id == user.id
        or (user.organization and u.organization == user.organization)
        or u.role == "admin"
    ]
    return {
        "users": [
            {
                "id": u.id,
                "username": u.username,
                "full_name": u.full_name,
                "email": u.email,
                "role": u.role,
                "jenkins_username": _resolve_jenkins_username(u.username, {}).get("jenkins_username"),
            }
            for u in scoped
        ]
    }


@router.get("/api/approvals/pending")
def list_pending_approvals(
    sub: Subscription = Depends(require_active_subscription),
    db: Session = Depends(get_db),
):
    return {"approvals": list_pending_workspace_approvals(db, sub)}


@router.get("/api/approvals/review")
def get_approval_review(
    token: Optional[str] = Query(None),
    pipeline: Optional[str] = Query(None),
    branch: Optional[str] = Query(None),
    build: Optional[int] = Query(None, ge=1),
    stage: Optional[str] = Query(None),
    gate: Optional[str] = Query(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_approval_review_context(
        db,
        user,
        token=token,
        pipeline_id=pipeline,
        branch=branch,
        build_number=build,
        stage=stage,
        gate=gate,
    )


@router.post("/api/approvals/review/decision")
def post_approval_review_decision(
    body: ApprovalReviewDecisionBody,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return {
        "approval": submit_approval_review_decision(
            db,
            user,
            approval_token=body.approval_token,
            decision=body.decision,
            comment=body.comment,
        )
    }


@router.get("/api/pipelines/{pipeline_id}/builds/{build_number}/approvals")
def get_build_approvals(
    pipeline_id: str,
    build_number: int,
    branch: Optional[str] = Query(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sub = resolve_approval_subscription(db, user, pipeline_id)
    items = sync_and_list_build_approvals(db, sub, pipeline_id, build_number, branch=branch)
    return {"pipeline_id": pipeline_id, "build_number": build_number, "approvals": items}


@router.post("/api/pipelines/{pipeline_id}/builds/{build_number}/approvals/approve")
def approve_build_gate(
    pipeline_id: str,
    build_number: int,
    body: ApprovalDecisionBody,
    branch: Optional[str] = Query(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sub = resolve_approval_subscription(db, user, pipeline_id)
    rec = decide_build_approval(
        db=db,
        sub=sub,
        user=user,
        pipeline_id=pipeline_id,
        build_number=build_number,
        approved=True,
        branch=branch,
        stage_name=body.stage_name,
        comment=body.comment,
    )
    return {"approval": rec}


@router.post("/api/pipelines/{pipeline_id}/builds/{build_number}/approvals/reject")
def reject_build_gate(
    pipeline_id: str,
    build_number: int,
    body: ApprovalDecisionBody,
    branch: Optional[str] = Query(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sub = resolve_approval_subscription(db, user, pipeline_id)
    rec = decide_build_approval(
        db=db,
        sub=sub,
        user=user,
        pipeline_id=pipeline_id,
        build_number=build_number,
        approved=False,
        branch=branch,
        stage_name=body.stage_name,
        comment=body.comment,
    )
    return {"approval": rec}

