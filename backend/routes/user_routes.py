from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session
from database import get_db, User, Tenant
import auth

router = APIRouter(prefix="/api/admin/users", tags=["users"])

VALID_USER_ROLES = {"super_admin", "tenant_admin", "tenant_user", "pending"}
VALID_AUTH_TYPES = {"local", "oidc"}

@router.get("")
def list_users(db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_admin)):
    if current_user.role == "super_admin":
        users = db.query(User).all()
    else:
        admin_tenants = set(current_user.allowed_tenants or ([current_user.tenant_id] if current_user.tenant_id else []))
        all_users = db.query(User).all()
        users = []
        for u in all_users:
            if u.id == current_user.id:
                users.append(u)
                continue
            if u.role not in ("tenant_user", "pending"):
                continue
            u_tenants = set(u.allowed_tenants or ([u.tenant_id] if u.tenant_id else []))
            if u_tenants.issubset(admin_tenants) and len(u_tenants) > 0:
                users.append(u)
        
    tenant_map = {tid: tname for tid, tname in db.query(Tenant.id, Tenant.name).all()}

    result = []
    for u in users:
        allowed_names = []
        if u.role == "super_admin":
            allowed_names_str = "Global System"
        else:
            if u.allowed_tenants:
                for tid in u.allowed_tenants:
                    if tid in tenant_map:
                        allowed_names.append(tenant_map[tid])
            if not allowed_names and u.tenant_id and u.tenant_id in tenant_map:
                allowed_names.append(tenant_map[u.tenant_id])
            allowed_names_str = ", ".join(allowed_names) if allowed_names else "None/No Workspaces"
            
        result.append({
            "id": u.id,
            "email": u.email,
            "name": u.name,
            "role": u.role,
            "is_active": u.is_active,
            "tenant_id": u.tenant_id,
            "tenant_name": allowed_names_str,
            "totp_enabled": u.totp_enabled,
            "auth_type": u.auth_type,
            "allowed_tenants": u.allowed_tenants or []
        })
    return result

@router.post("")
def create_user(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_admin)):
    email = (payload.get("email") or "").strip()
    name = (payload.get("name") or "").strip()
    password = payload.get("password")
    role = (payload.get("role") or "tenant_user").strip()
    tenant_id = payload.get("tenant_id")
    auth_type = (payload.get("auth_type") or "local").strip().lower()

    if role not in VALID_USER_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role specified")
    if auth_type not in VALID_AUTH_TYPES:
        raise HTTPException(status_code=400, detail="Invalid authentication type specified")

    if not email or "@" not in email or not name or (auth_type == "local" and not password):
        raise HTTPException(status_code=400, detail="Valid email and name are required (and password for local accounts)")
    if auth_type == "local" and len(str(password)) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")

    # Unique case-insensitive email check
    existing = db.query(User).filter(func.lower(User.email) == email.lower()).first()
    if existing:
        raise HTTPException(status_code=400, detail="A user with this email address already exists")

    # Enforce scoping rules
    raw_allowed = payload.get("allowed_tenants", [])
    allowed_tenants = []
    if isinstance(raw_allowed, list):
        for tid_val in raw_allowed:
            try:
                allowed_tenants.append(int(tid_val))
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="Invalid tenant ID in allowed_tenants")

    if current_user.role != "super_admin":
        # Tenant admins can only create users within their own tenant context
        tenant_id = current_user.tenant_id
        allowed_tenants = [tenant_id] if tenant_id else []
        if role not in ["tenant_admin", "tenant_user", "pending"]:
            raise HTTPException(status_code=403, detail="Tenant administrators cannot create super_admin users")
    else:
        if role == "super_admin":
            tenant_id = None
            allowed_tenants = []
        else:
            if allowed_tenants:
                tenant_id = allowed_tenants[0]
            else:
                tenant_id = payload.get("tenant_id")
                if tenant_id is not None:
                    try:
                        tenant_id = int(tenant_id)
                    except (TypeError, ValueError):
                        raise HTTPException(status_code=400, detail="Invalid tenant_id")
                    allowed_tenants = [tenant_id]
            
    user = User(
        email=email,
        name=name,
        password_hash=auth.hash_password(str(password)) if (auth_type == "local" and password) else None,
        role=role,
        tenant_id=tenant_id,
        allowed_tenants=allowed_tenants,
        is_active=bool(payload.get("is_active", True)),
        auth_type=auth_type
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    
    return {"status": "success", "user_id": user.id}

@router.put("/{user_id}")
def update_user(user_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_admin)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    if current_user.role != "super_admin":
        if user.role not in ("tenant_user", "pending"):
            raise HTTPException(status_code=403, detail="Not authorized to edit users with administrative roles")
        admin_tenants = set(current_user.allowed_tenants or ([current_user.tenant_id] if current_user.tenant_id else []))
        user_tenants = set(user.allowed_tenants or ([user.tenant_id] if user.tenant_id else []))
        if not user_tenants.issubset(admin_tenants) or len(user_tenants) == 0:
            raise HTTPException(status_code=403, detail="Not authorized to edit users outside your workspace context scopes")

    revoke_tokens = False

    if "name" in payload and str(payload.get("name") or "").strip():
        user.name = str(payload["name"]).strip()
    if "email" in payload:
        new_email = str(payload["email"] or "").strip()
        if not new_email or "@" not in new_email:
            raise HTTPException(status_code=400, detail="Invalid email address")
        if new_email.lower() != (user.email or "").lower():
            existing = db.query(User).filter(func.lower(User.email) == new_email.lower(), User.id != user.id).first()
            if existing:
                raise HTTPException(status_code=400, detail="Email address is already in use")
            user.email = new_email
            revoke_tokens = True
        elif new_email != user.email:
            user.email = new_email
            
    if "role" in payload:
        new_role = str(payload["role"] or "").strip()
        if new_role not in VALID_USER_ROLES:
            raise HTTPException(status_code=400, detail="Invalid role specified")
        if current_user.role == "super_admin":
            if user.role != new_role:
                revoke_tokens = True
            user.role = new_role
        else:
            if new_role not in ["tenant_admin", "tenant_user", "pending"]:
                raise HTTPException(status_code=403, detail="Invalid role modification permissions")
            if user.role != new_role:
                revoke_tokens = True
            user.role = new_role
            
    if "allowed_tenants" in payload and current_user.role == "super_admin":
        raw_allowed = payload["allowed_tenants"] or []
        if not isinstance(raw_allowed, list):
            raise HTTPException(status_code=400, detail="allowed_tenants must be a list")
        clean_allowed = []
        for tid_val in raw_allowed:
            try:
                clean_allowed.append(int(tid_val))
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="Invalid tenant ID in allowed_tenants")
        user.allowed_tenants = clean_allowed
        user.tenant_id = clean_allowed[0] if clean_allowed else None
        revoke_tokens = True
    elif "tenant_id" in payload and current_user.role == "super_admin":
        raw_tid = payload["tenant_id"]
        if raw_tid is not None:
            try:
                raw_tid = int(raw_tid)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="Invalid tenant_id")
        user.tenant_id = raw_tid
        user.allowed_tenants = [raw_tid] if raw_tid else []
        revoke_tokens = True
        
    if "is_active" in payload:
        new_active = bool(payload["is_active"])
        if user.id == current_user.id and not new_active:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own account")
        if not new_active and user.is_active:
            revoke_tokens = True
        user.is_active = new_active
        
    if payload.get("reset_2fa") or payload.get("disable_2fa"):
        user.totp_enabled = False
        user.totp_secret = None
        revoke_tokens = True

    if "auth_type" in payload:
        new_auth_type = str(payload["auth_type"] or "").strip().lower()
        if new_auth_type not in VALID_AUTH_TYPES:
            raise HTTPException(status_code=400, detail="Invalid authentication type")
        if new_auth_type != user.auth_type:
            if current_user.role != "super_admin":
                raise HTTPException(status_code=403, detail="Only super_admin can switch user authentication type")
            user.auth_type = new_auth_type
            revoke_tokens = True
            if user.auth_type == "oidc":
                user.totp_enabled = False
                user.totp_secret = None
                user.password_hash = None
        
    if "password" in payload and payload["password"]:
        if user.auth_type != "local":
            raise HTTPException(status_code=400, detail="Cannot set a local password for an OIDC account")
        if len(str(payload["password"])) < 8:
            raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
        user.password_hash = auth.hash_password(str(payload["password"]))
        revoke_tokens = True

    if revoke_tokens:
        user.token_version = (user.token_version or 1) + 1
        
    db.commit()
    return {"status": "success"}

@router.delete("/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_admin)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="You cannot delete your own account")
        
    if current_user.role != "super_admin":
        if user.role not in ("tenant_user", "pending"):
            raise HTTPException(status_code=403, detail="Not authorized to delete users with administrative roles")
        admin_tenants = set(current_user.allowed_tenants or ([current_user.tenant_id] if current_user.tenant_id else []))
        user_tenants = set(user.allowed_tenants or ([user.tenant_id] if user.tenant_id else []))
        if not user_tenants.issubset(admin_tenants) or len(user_tenants) == 0:
            raise HTTPException(status_code=403, detail="Not authorized to delete users outside your workspace context scopes")
            
    db.delete(user)
    db.commit()
    return {"status": "success"}
