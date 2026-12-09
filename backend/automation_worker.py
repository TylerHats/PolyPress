import logging
import asyncio
from datetime import datetime, timedelta
import re

from sqlalchemy.exc import IntegrityError
from database import SessionLocal, AutomationFlow, AutomationState, AutomationLog, Subscriber, QueueItem, Campaign, Tenant, utcnow
from suppression_service import is_suppressed

logger = logging.getLogger("polypress.automation")

MAX_FLOW_DEPTH = 50


def evaluate_condition_single(subscriber: Subscriber, field: str, operator: str, value) -> bool:
    target_value = ("" if value is None else str(value)).strip().lower()

    if not field:
        return False

    sub_value = ""
    if field == "email":
        sub_value = subscriber.email or ""
    elif field == "name":
        sub_value = subscriber.name or ""
    elif field == "status":
        sub_value = subscriber.status or ""
    elif field == "last_open_days":
        if not subscriber.last_open_at:
            days = 99999
        else:
            days = (utcnow() - subscriber.last_open_at).days
        if value is None or str(value).strip() == "":
            return False
        try:
            target_days = int(value)
            if operator == "less_than":
                return days < target_days
            elif operator == "greater_than":
                return days > target_days
            elif operator == "equals":
                return days == target_days
            return False
        except (TypeError, ValueError):
            return False
    elif field == "opens_count":
        cnt = subscriber.opens_count or 0
        if value is None or str(value).strip() == "":
            return False
        try:
            target_cnt = int(value)
            if operator == "less_than":
                return cnt < target_cnt
            elif operator == "greater_than":
                return cnt > target_cnt
            elif operator == "equals":
                return cnt == target_cnt
            return False
        except (TypeError, ValueError):
            return False
    elif field == "location":
        sub_value = subscriber.ip_location or ""
    elif field.startswith("tag"):
        if isinstance(subscriber.tags, list):
            tags = [str(t).strip().lower() for t in subscriber.tags if str(t).strip()]
        else:
            tags = [t.strip().lower() for t in str(subscriber.tags or "").split(",") if t.strip()]
        if operator in ("contains", "equals"):
            return target_value in tags if target_value else False
        if operator in ("not_contains", "not_equals"):
            return target_value not in tags if target_value else True
        if operator == "is_set":
            return bool(tags)
        if operator == "is_not_set":
            return not bool(tags)
        return False
    else:
        if isinstance(subscriber.custom_data, dict) and field in subscriber.custom_data:
            raw_cd = subscriber.custom_data.get(field)
            sub_value = "" if raw_cd is None else raw_cd

    sub_value = ("" if sub_value is None else str(sub_value)).strip().lower()

    if operator == "equals":
        return sub_value == target_value
    elif operator == "not_equals":
        return sub_value != target_value
    elif operator == "contains":
        return target_value in sub_value
    elif operator == "not_contains":
        return target_value not in sub_value
    elif operator == "is_set":
        return bool(sub_value)
    elif operator == "is_not_set":
        return not bool(sub_value)
    
    return False

def evaluate_condition_list(subscriber: Subscriber, conditions: list) -> bool:
    valid_conds = [c for c in (conditions or []) if isinstance(c, dict)]
    if not valid_conds:
        return True
        
    result = evaluate_condition_single(
        subscriber, 
        valid_conds[0].get("field", ""), 
        valid_conds[0].get("operator", "equals"), 
        valid_conds[0].get("value", "")
    )
    
    for i in range(1, len(valid_conds)):
        cond = valid_conds[i]
        logic = str(cond.get("logic") or "and").lower()
        cond_res = evaluate_condition_single(
            subscriber, 
            cond.get("field", ""), 
            cond.get("operator", "equals"), 
            cond.get("value", "")
        )
        if logic == "or":
            result = result or cond_res
        else:
            result = result and cond_res
            
    return result

def evaluate_condition(subscriber: Subscriber, config: dict) -> bool:
    """
    Evaluates condition configuration against subscriber properties and custom fields.
    """
    cfg = config if isinstance(config, dict) else {}
    if "conditions" in cfg and isinstance(cfg["conditions"], list) and len(cfg["conditions"]) > 0:
        return evaluate_condition_list(subscriber, cfg["conditions"])

    primary_ok = evaluate_condition_single(
        subscriber, 
        cfg.get("field", ""), 
        cfg.get("operator", "equals"), 
        cfg.get("value", "")
    )
    if cfg.get("enable_or"):
        secondary_ok = evaluate_condition_single(
            subscriber, 
            cfg.get("or_field", ""), 
            cfg.get("or_operator", "equals"), 
            cfg.get("or_value", "")
        )
        return primary_ok or secondary_ok
    return primary_ok

def find_node_and_parent(nodes: list, target_id: str, _depth: int = 0) -> tuple[dict, list]:
    """
    Finds a node and its containing array (parent array) in the flow tree.
    """
    if _depth > MAX_FLOW_DEPTH or not isinstance(nodes, list):
        return None, None
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node.get("id") == target_id:
            return node, nodes
        if node.get("type") == "condition":
            found_node, found_parent = find_node_and_parent(node.get("true_nodes") or [], target_id, _depth + 1)
            if found_node:
                return found_node, found_parent
            found_node, found_parent = find_node_and_parent(node.get("false_nodes") or [], target_id, _depth + 1)
            if found_node:
                return found_node, found_parent
    return None, None

def find_node_parent_and_ancestors(nodes: list, target_id: str, ancestors: list = None, _depth: int = 0) -> tuple[dict, list, list]:
    if _depth > MAX_FLOW_DEPTH or not isinstance(nodes, list):
        return None, None, None
    if ancestors is None:
        ancestors = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node.get("id") == target_id:
            return node, nodes, ancestors
        if node.get("type") == "condition":
            found_node, found_parent, found_anc = find_node_parent_and_ancestors(
                node.get("true_nodes") or [], target_id, ancestors + [node], _depth + 1
            )
            if found_node:
                return found_node, found_parent, found_anc
            found_node, found_parent, found_anc = find_node_parent_and_ancestors(
                node.get("false_nodes") or [], target_id, ancestors + [node], _depth + 1
            )
            if found_node:
                return found_node, found_parent, found_anc
    return None, None, None

def is_descendant(nodes: list, target_id: str, _depth: int = 0) -> bool:
    if _depth > MAX_FLOW_DEPTH or not isinstance(nodes, list):
        return False
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node.get("id") == target_id:
            return True
        if node.get("type") == "condition":
            if is_descendant(node.get("true_nodes") or [], target_id, _depth + 1):
                return True
            if is_descendant(node.get("false_nodes") or [], target_id, _depth + 1):
                return True
    return False

def get_next_step_after_node(nodes: list, node_id: str, _depth: int = 0) -> str:
    if _depth > MAX_FLOW_DEPTH or not node_id or not isinstance(nodes, list):
        return None
    node, parent_array, ancestors = find_node_parent_and_ancestors(nodes, node_id)
    if not node or not parent_array:
        return None
    idx = parent_array.index(node)
    if idx + 1 < len(parent_array) and isinstance(parent_array[idx + 1], dict):
        return parent_array[idx + 1].get("id")
    # If parent array ended, traverse up ancestors
    if ancestors:
        parent_condition = ancestors[-1]
        is_true_branch = is_descendant(parent_condition.get("true_nodes") or [], node_id)
        config = parent_condition.get("config") or {}
        if not isinstance(config, dict):
            config = {}
        if is_true_branch:
            if config.get("true_continue"):
                return get_next_step_after_node(nodes, parent_condition.get("id"), _depth + 1)
        else:
            if config.get("false_continue"):
                return get_next_step_after_node(nodes, parent_condition.get("id"), _depth + 1)
    return None


def _flow_matches_list(flow: AutomationFlow, list_id: int) -> bool:
    flow_data = flow.flow_data if isinstance(flow.flow_data, dict) else {}
    trigger = flow_data.get("trigger") or {}
    if not isinstance(trigger, dict):
        return False
    if trigger.get("any_list") or trigger.get("list_id") == "any":
        return True
    parsed_ids: set[int] = set()
    raw_list_ids = trigger.get("list_ids")
    if isinstance(raw_list_ids, list):
        for raw_lid in raw_list_ids:
            try:
                parsed_ids.add(int(raw_lid))
            except (TypeError, ValueError):
                continue
    old_list_id = trigger.get("list_id")
    if old_list_id not in (None, "", "any"):
        try:
            parsed_ids.add(int(old_list_id))
        except (TypeError, ValueError):
            pass
    return int(list_id) in parsed_ids


def trigger_automations_on_list_join_bulk(db, subscribers: list[Subscriber], list_id: int) -> int:
    """
    Bulk-trigger matching active automation flows for newly added subscribers in a list
    using grouped queries and a single transaction commit.
    """
    if not subscribers or not list_id:
        return 0
    clean_subs = [s for s in subscribers if s and getattr(s, "id", None) and getattr(s, "tenant_id", None)]
    if not clean_subs:
        return 0

    tenant_id = clean_subs[0].tenant_id
    triggered_count = 0
    try:
        active_flows = db.query(AutomationFlow).filter(
            AutomationFlow.tenant_id == tenant_id,
            AutomationFlow.is_active == True,
        ).all()
        matching_flows = [f for f in active_flows if _flow_matches_list(f, list_id)]
        if not matching_flows:
            return 0

        sub_ids = [s.id for s in clean_subs]
        flow_ids = [f.id for f in matching_flows]
        existing_pairs = set(
            db.query(AutomationState.flow_id, AutomationState.subscriber_id)
            .filter(
                AutomationState.flow_id.in_(flow_ids),
                AutomationState.subscriber_id.in_(sub_ids),
            )
            .all()
        )

        now = utcnow()
        to_add = []
        for flow in matching_flows:
            flow_data = flow.flow_data if isinstance(flow.flow_data, dict) else {}
            nodes = flow_data.get("nodes") or []
            if not isinstance(nodes, list) or not nodes or not isinstance(nodes[0], dict):
                continue
            first_node_id = nodes[0].get("id")
            if not first_node_id:
                continue
            for sub in clean_subs:
                if (flow.id, sub.id) in existing_pairs:
                    continue
                existing_pairs.add((flow.id, sub.id))
                to_add.append(
                    AutomationState(
                        tenant_id=sub.tenant_id,
                        flow_id=flow.id,
                        subscriber_id=sub.id,
                        current_node_id=first_node_id,
                        status="waiting",
                        scheduled_for=now,
                    )
                )
                to_add.append(
                    AutomationLog(
                        tenant_id=sub.tenant_id,
                        flow_id=flow.id,
                        subscriber_id=sub.id,
                        node_id="trigger",
                        node_type="trigger",
                        action_taken="Triggered list join flow",
                        details=f"Subscriber {sub.email} joined list {list_id}",
                    )
                )
                triggered_count += 1

        if to_add:
            db.add_all(to_add)
            db.commit()
    except Exception as e:
        logger.exception(f"Error bulk-triggering list join automations: {e}")
        try:
            db.rollback()
        except Exception:
            pass
        return 0
    return triggered_count


def trigger_automation_on_list_join(db, subscriber: Subscriber, list_id: int):
    """
    Checks active flows for list join triggers and launches AutomationStates.
    """
    if not subscriber or not getattr(subscriber, "id", None):
        return
    trigger_automations_on_list_join_bulk(db, [subscriber], list_id)

def _process_automation_states_tick_sync() -> int:
    """Process one batch of due automation states inside a dedicated sync DB session."""
    db = SessionLocal()
    try:
        now = utcnow()
        pending_states = db.query(AutomationState).filter(
            AutomationState.status == "waiting",
            AutomationState.scheduled_for <= now
        ).order_by(AutomationState.scheduled_for.asc(), AutomationState.id.asc()).limit(100).all()

        if not pending_states:
            return 0

        for state in pending_states:
            state_id = state.id
            try:
                flow = db.query(AutomationFlow).filter(
                    AutomationFlow.id == state.flow_id,
                    AutomationFlow.tenant_id == state.tenant_id,
                ).first()
                subscriber = db.query(Subscriber).filter(
                    Subscriber.id == state.subscriber_id,
                    Subscriber.tenant_id == state.tenant_id,
                ).first()

                if not flow or not flow.is_active or not subscriber or subscriber.status in ["unsubscribed", "bounced", "spam"]:
                    state.status = "completed"
                    db.commit()
                    continue

                flow_data = flow.flow_data if isinstance(flow.flow_data, dict) else {}
                nodes = flow_data.get("nodes") or []

                node, parent_array = find_node_and_parent(nodes, state.current_node_id)
                if not node:
                    state.status = "completed"
                    db.commit()
                    continue

                node_type = node.get("type")
                config = node.get("config") or {}
                if not isinstance(config, dict):
                    config = {}
                logger.info(f"Processing node {state.current_node_id} ({node_type}) for state {state.id}")

                if node_type == "delay":
                    raw_dur = config.get("duration_value")
                    try:
                        duration = max(0, int(raw_dur if raw_dur not in (None, "") else 1))
                    except (TypeError, ValueError):
                        duration = 1
                    unit = config.get("duration_unit") or "days"
                    if unit == "minutes":
                        delta = timedelta(minutes=duration)
                    elif unit == "hours":
                        delta = timedelta(hours=duration)
                    else:
                        delta = timedelta(days=duration)

                    state.scheduled_for = now + delta
                    state.current_node_id = get_next_step_after_node(nodes, node.get("id"))
                    if not state.current_node_id:
                        state.status = "completed"
                    db.add(AutomationLog(
                        tenant_id=state.tenant_id,
                        flow_id=state.flow_id,
                        subscriber_id=state.subscriber_id,
                        node_id=node.get("id"),
                        node_type="delay",
                        action_taken=f"Waiting for {duration} {unit}",
                        details=f"Scheduled next execution step at {state.scheduled_for} UTC",
                    ))
                    db.commit()

                elif node_type == "action_send_email":
                    raw_cid = config.get("campaign_id")
                    try:
                        campaign_id = int(raw_cid) if raw_cid not in (None, "") else None
                    except (TypeError, ValueError):
                        campaign_id = None

                    campaign = (
                        db.query(Campaign).filter(
                            Campaign.id == campaign_id,
                            Campaign.tenant_id == state.tenant_id,
                        ).first()
                        if campaign_id
                        else None
                    )

                    if not campaign:
                        db.add(AutomationLog(
                            tenant_id=state.tenant_id,
                            flow_id=state.flow_id,
                            subscriber_id=state.subscriber_id,
                            node_id=node.get("id"),
                            node_type="action",
                            action_taken="Failed to send email",
                            details="Target campaign template not found, deleted, or outside tenant.",
                        ))
                        state.current_node_id = get_next_step_after_node(nodes, node.get("id"))
                        if not state.current_node_id:
                            state.status = "completed"
                        db.commit()
                        continue

                    if campaign.status not in ("automation", "sending", "flushing"):
                        db.add(AutomationLog(
                            tenant_id=state.tenant_id,
                            flow_id=state.flow_id,
                            subscriber_id=state.subscriber_id,
                            node_id=node.get("id"),
                            node_type="action",
                            action_taken="Skipped email (inactive campaign status)",
                            details=f"Campaign '{campaign.name}' (ID: {campaign.id}) has non-sendable status '{campaign.status}'.",
                        ))
                        state.current_node_id = get_next_step_after_node(nodes, node.get("id"))
                        if not state.current_node_id:
                            state.status = "completed"
                        state.scheduled_for = utcnow()
                        db.commit()
                        continue

                    if is_suppressed(db, state.tenant_id, subscriber.email):
                        db.add(AutomationLog(
                            tenant_id=state.tenant_id,
                            flow_id=state.flow_id,
                            subscriber_id=state.subscriber_id,
                            node_id=node.get("id"),
                            node_type="action",
                            action_taken="Skipped email (globally suppressed)",
                            details=f"Skipped sending campaign '{campaign.name}' to suppressed address {subscriber.email}.",
                        ))
                        state.current_node_id = get_next_step_after_node(nodes, node.get("id"))
                        if not state.current_node_id:
                            state.status = "completed"
                        state.scheduled_for = utcnow()
                        db.commit()
                        continue

                    # Enqueue QueueItem, advance AutomationState, and log atomically in ONE commit
                    db.add(QueueItem(
                        tenant_id=state.tenant_id,
                        campaign_id=campaign.id,
                        subscriber_id=subscriber.id,
                        email=subscriber.email,
                        subject=campaign.subject,
                        body_html=None,
                        status="pending",
                    ))
                    state.current_node_id = get_next_step_after_node(nodes, node.get("id"))
                    if not state.current_node_id:
                        state.status = "completed"
                    state.scheduled_for = utcnow()
                    db.add(AutomationLog(
                        tenant_id=state.tenant_id,
                        flow_id=state.flow_id,
                        subscriber_id=state.subscriber_id,
                        node_id=node.get("id"),
                        node_type="action",
                        action_taken="Queued automated email",
                        details=f"Queued campaign '{campaign.name}' (ID: {campaign.id}) for dispatch to {subscriber.email}.",
                    ))
                    db.commit()

                elif node_type == "condition":
                    is_true = evaluate_condition(subscriber, config)
                    next_id = None
                    if config.get("enable_else_branch"):
                        branch_nodes = (node.get("true_nodes") or []) if is_true else (node.get("false_nodes") or [])
                        if isinstance(branch_nodes, list) and branch_nodes and isinstance(branch_nodes[0], dict):
                            next_id = branch_nodes[0].get("id")
                        else:
                            should_continue = config.get("true_continue") if is_true else config.get("false_continue")
                            if should_continue:
                                next_id = get_next_step_after_node(nodes, node.get("id"))
                    else:
                        if is_true or config.get("false_continue"):
                            next_id = get_next_step_after_node(nodes, node.get("id"))

                    state.current_node_id = next_id
                    if not state.current_node_id:
                        state.status = "completed"
                    state.scheduled_for = utcnow()
                    db.add(AutomationLog(
                        tenant_id=state.tenant_id,
                        flow_id=state.flow_id,
                        subscriber_id=state.subscriber_id,
                        node_id=node.get("id"),
                        node_type="condition",
                        action_taken=f"Evaluated condition to {is_true}",
                        details=f"Logic criteria evaluated to {is_true}. Next step: {next_id}.",
                    ))
                    db.commit()

                else:
                    idx = parent_array.index(node)
                    next_node = parent_array[idx + 1] if (idx + 1 < len(parent_array) and isinstance(parent_array[idx + 1], dict)) else None
                    state.current_node_id = next_node.get("id") if next_node else None
                    if not state.current_node_id:
                        state.status = "completed"
                    db.commit()
            except Exception as state_err:
                logger.exception(f"Error processing automation state {state_id}: {state_err}")
                try:
                    db.rollback()
                    bad_state = db.query(AutomationState).filter(AutomationState.id == state_id).first()
                    if bad_state:
                        bad_state.scheduled_for = now + timedelta(minutes=5)
                        db.commit()
                except Exception:
                    try:
                        db.rollback()
                    except Exception:
                        pass

        return len(pending_states)
    finally:
        db.close()


async def process_automation_states():
    """
    Processes all scheduled automation states off the asyncio event loop via asyncio.to_thread().
    """
    while True:
        try:
            processed = await asyncio.to_thread(_process_automation_states_tick_sync)
            await asyncio.sleep(0.1 if processed >= 100 else 2.0)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.exception(f"Error in process_automation_states: {e}")
            await asyncio.sleep(2.0)
