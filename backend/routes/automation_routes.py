from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.orm import Session, joinedload

from database import get_db, AutomationFlow, AutomationLog, AutomationState, User, SubscriberList, Campaign, utcnow
import auth

router = APIRouter(prefix="/api/automations", tags=["automations"])


def _collect_flow_campaign_ids(nodes: list) -> list[int]:
    """Recursively collect all referenced campaign_id integers inside flow action nodes."""
    cids: list[int] = []
    if not isinstance(nodes, list):
        return cids
    for node in nodes:
        if not isinstance(node, dict):
            continue
        config = node.get("config") or {}
        if isinstance(config, dict) and config.get("campaign_id") not in (None, ""):
            try:
                cid = int(config["campaign_id"])
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="Invalid campaign_id in automation node")
            if cid <= 0:
                raise HTTPException(status_code=400, detail="Invalid campaign_id in automation node")
            cids.append(cid)
        cids.extend(_collect_flow_campaign_ids(node.get("true_nodes") or []))
        cids.extend(_collect_flow_campaign_ids(node.get("false_nodes") or []))
    return cids


def _validate_flow_data_tenant_ownership(db: Session, tenant_id: int, flow_data: dict) -> None:
    """Ensure flow_data is well-formed and every list/campaign referenced belongs to tenant_id."""
    if not isinstance(flow_data, dict):
        raise HTTPException(status_code=400, detail="flow_data must be a JSON object")

    nodes = flow_data.get("nodes")
    if nodes is not None and not isinstance(nodes, list):
        raise HTTPException(status_code=400, detail="flow_data.nodes must be a list")

    trigger = flow_data.get("trigger")
    if trigger is not None and not isinstance(trigger, dict):
        raise HTTPException(status_code=400, detail="flow_data.trigger must be a JSON object")

    if isinstance(trigger, dict):
        raw_list_ids: list = []
        if isinstance(trigger.get("list_ids"), list):
            raw_list_ids.extend(trigger["list_ids"])
        if trigger.get("list_id") not in (None, "", "any"):
            raw_list_ids.append(trigger["list_id"])

        parsed_list_ids: set[int] = set()
        for raw_lid in raw_list_ids:
            if raw_lid in (None, "", "any"):
                continue
            try:
                lid = int(raw_lid)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="Invalid list_id in automation trigger")
            if lid <= 0:
                raise HTTPException(status_code=400, detail="Invalid list_id in automation trigger")
            parsed_list_ids.add(lid)

        if isinstance(trigger.get("list_ids"), list):
            normalized_lids: list[int] = []
            seen_lids: set[int] = set()
            for raw_lid in trigger["list_ids"]:
                if raw_lid in (None, "", "any"):
                    continue
                lid_val = int(raw_lid)
                if lid_val not in seen_lids:
                    seen_lids.add(lid_val)
                    normalized_lids.append(lid_val)
            trigger["list_ids"] = normalized_lids

        if parsed_list_ids:
            owned_count = db.query(SubscriberList.id).filter(
                SubscriberList.tenant_id == tenant_id,
                SubscriberList.id.in_(parsed_list_ids),
            ).count()
            if owned_count != len(parsed_list_ids):
                raise HTTPException(
                    status_code=403,
                    detail="Automation trigger references a subscriber list outside this tenant",
                )

    referenced_campaigns = set(_collect_flow_campaign_ids(nodes or []))
    if referenced_campaigns:
        owned_camp_count = db.query(Campaign.id).filter(
            Campaign.tenant_id == tenant_id,
            Campaign.id.in_(referenced_campaigns),
        ).count()
        if owned_camp_count != len(referenced_campaigns):
            raise HTTPException(
                status_code=403,
                detail="Automation references a campaign outside this tenant",
            )

@router.get("")
def list_automations(db: Session = Depends(get_db), current_user: User = Depends(auth.get_current_user)):
    if not current_user.tenant_id:
        if current_user.role == "super_admin":
            flows = db.query(AutomationFlow).order_by(AutomationFlow.created_at.desc()).all()
            return flows
        raise HTTPException(status_code=400, detail="User not associated with a tenant")
    
    flows = db.query(AutomationFlow).filter(AutomationFlow.tenant_id == current_user.tenant_id).order_by(AutomationFlow.created_at.desc()).all()
    return flows

@router.post("")
def create_automation(payload: dict = Body(...), db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    tenant_id = current_user.tenant_id
    if not tenant_id:
        if current_user.role == "super_admin":
            # Default to first tenant if admin is creating a flow
            from database import Tenant
            first_t = db.query(Tenant).first()
            if not first_t:
                raise HTTPException(status_code=400, detail="No tenants configured. Super admin must create a tenant first.")
            tenant_id = first_t.id
        else:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        
    name = payload.get("name", "New Flow")
    description = payload.get("description", "")
    flow_data = payload.get("flow_data", {"nodes": []})
    _validate_flow_data_tenant_ownership(db, tenant_id, flow_data)
    
    flow = AutomationFlow(
        tenant_id=tenant_id,
        name=name,
        description=description,
        flow_data=flow_data,
        is_active=False
    )
    db.add(flow)
    db.commit()
    db.refresh(flow)
    return flow

@router.get("/{flow_id}")
def get_automation(flow_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.get_current_user)):
    if not current_user.tenant_id and current_user.role != "super_admin":
        raise HTTPException(status_code=400, detail="User not associated with a tenant")
        
    query = db.query(AutomationFlow).filter(AutomationFlow.id == flow_id)
    if current_user.tenant_id:
        query = query.filter(AutomationFlow.tenant_id == current_user.tenant_id)
    flow = query.first()
    
    if not flow:
        raise HTTPException(status_code=404, detail="Automation flow not found")
        
    return flow

@router.put("/{flow_id}")
def update_automation(flow_id: int, payload: dict = Body(...), db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if not current_user.tenant_id and current_user.role != "super_admin":
        raise HTTPException(status_code=400, detail="User not associated with a tenant")
        
    query = db.query(AutomationFlow).filter(AutomationFlow.id == flow_id)
    if current_user.tenant_id:
        query = query.filter(AutomationFlow.tenant_id == current_user.tenant_id)
    flow = query.first()
    
    if not flow:
        raise HTTPException(status_code=404, detail="Automation flow not found")

    if "flow_data" in payload:
        _validate_flow_data_tenant_ownership(db, flow.tenant_id, payload["flow_data"])
        
    flow.name = payload.get("name", flow.name)
    flow.description = payload.get("description", flow.description)
    flow.flow_data = payload.get("flow_data", flow.flow_data)
    flow.is_active = payload.get("is_active", flow.is_active)
    flow.updated_at = utcnow()
    
    db.commit()
    db.refresh(flow)
    return flow

@router.delete("/{flow_id}")
def delete_automation(flow_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if not current_user.tenant_id and current_user.role != "super_admin":
        raise HTTPException(status_code=400, detail="User not associated with a tenant")
        
    query = db.query(AutomationFlow).filter(AutomationFlow.id == flow_id)
    if current_user.tenant_id:
        query = query.filter(AutomationFlow.tenant_id == current_user.tenant_id)
    flow = query.first()
    
    if not flow:
        raise HTTPException(status_code=404, detail="Automation flow not found")

    db.query(AutomationLog).filter(AutomationLog.flow_id == flow.id).delete(synchronize_session=False)
    db.query(AutomationState).filter(AutomationState.flow_id == flow.id).delete(synchronize_session=False)
    db.delete(flow)
    db.commit()
    return {"detail": "Automation flow deleted successfully"}

@router.get("/{flow_id}/logs")
def get_automation_logs(flow_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.get_current_user)):
    if not current_user.tenant_id and current_user.role != "super_admin":
        raise HTTPException(status_code=400, detail="User not associated with a tenant")
        
    query = db.query(AutomationFlow).filter(AutomationFlow.id == flow_id)
    if current_user.tenant_id:
        query = query.filter(AutomationFlow.tenant_id == current_user.tenant_id)
    flow = query.first()
    
    if not flow:
        raise HTTPException(status_code=404, detail="Automation flow not found")
        
    log_query = db.query(AutomationLog).options(joinedload(AutomationLog.subscriber)).filter(AutomationLog.flow_id == flow_id)
    if current_user.tenant_id:
        log_query = log_query.filter(AutomationLog.tenant_id == current_user.tenant_id)
    logs = log_query.order_by(AutomationLog.created_at.desc()).limit(100).all()
    
    # Return formatted logs list
    result = []
    for log in logs:
        sub_email = "Unknown"
        if log.subscriber:
            sub_email = log.subscriber.email
            
        result.append({
            "id": log.id,
            "subscriber_email": sub_email,
            "node_id": log.node_id,
            "node_type": log.node_type,
            "action_taken": log.action_taken,
            "details": log.details,
            "created_at": log.created_at
        })
        
    return result
