from uuid import UUID

from fastapi import APIRouter

from app.schemas.registry import (
    AgentCreate,
    AgentOut,
    AgentUpdate,
    KeyCreate,
    KeyCreated,
    KeyOut,
    PermissionCreate,
    PermissionOut,
    ToolCreate,
    ToolOut,
)

from .deps import Admin, CurrentUser, Svc

router = APIRouter(prefix="/v1", tags=["registry"])


@router.post("/agents", status_code=201)
def create_agent(who: Admin, body: AgentCreate, svc: Svc) -> AgentOut:
    return AgentOut.model_validate(svc.registry.create_agent(who, body))


@router.get("/agents")
def list_agents(who: CurrentUser, svc: Svc) -> list[AgentOut]:
    return [AgentOut.model_validate(a) for a in svc.registry.list_agents(who)]


@router.get("/agents/{agent_id}")
def get_agent(who: CurrentUser, agent_id: UUID, svc: Svc) -> AgentOut:
    return AgentOut.model_validate(svc.registry.get_agent(who, agent_id))


@router.patch("/agents/{agent_id}")
def update_agent(who: Admin, agent_id: UUID, body: AgentUpdate, svc: Svc) -> AgentOut:
    return AgentOut.model_validate(svc.registry.update_agent(who, agent_id, body))


@router.post("/agents/{agent_id}/keys", status_code=201)
def create_key(who: Admin, agent_id: UUID, body: KeyCreate, svc: Svc) -> KeyCreated:
    key, secret = svc.registry.create_key(who, agent_id, body)
    return KeyCreated(**KeyOut.model_validate(key).model_dump(), key=secret)


@router.get("/agents/{agent_id}/keys")
def list_keys(who: Admin, agent_id: UUID, svc: Svc) -> list[KeyOut]:
    return [KeyOut.model_validate(k) for k in svc.registry.list_keys(who, agent_id)]


@router.delete("/agents/{agent_id}/keys/{key_id}", status_code=204)
def revoke_key(who: Admin, agent_id: UUID, key_id: UUID, svc: Svc) -> None:
    svc.registry.revoke_key(who, agent_id, key_id)


@router.post("/tools", status_code=201)
def create_tool(who: Admin, body: ToolCreate, svc: Svc) -> ToolOut:
    return ToolOut.model_validate(svc.registry.create_tool(who, body))


@router.get("/tools")
def list_tools(who: CurrentUser, svc: Svc) -> list[ToolOut]:
    return [ToolOut.model_validate(t) for t in svc.registry.list_tools(who)]


@router.post("/agents/{agent_id}/permissions", status_code=201)
def grant_permission(who: Admin, agent_id: UUID, body: PermissionCreate, svc: Svc) -> PermissionOut:
    return PermissionOut.model_validate(svc.registry.grant(who, agent_id, body))


@router.get("/agents/{agent_id}/permissions")
def list_permissions(who: CurrentUser, agent_id: UUID, svc: Svc) -> list[PermissionOut]:
    return [PermissionOut.model_validate(p) for p in svc.registry.list_permissions(who, agent_id)]


@router.delete("/agents/{agent_id}/permissions/{permission_id}", status_code=204)
def revoke_permission(who: Admin, agent_id: UUID, permission_id: UUID, svc: Svc) -> None:
    svc.registry.revoke_permission(who, agent_id, permission_id)
