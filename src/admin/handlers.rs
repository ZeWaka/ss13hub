use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::audit;
use crate::auth::extractors::{self, SessionUser};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

use super::queries;

#[derive(Deserialize)]
pub struct ListUsersQuery {
    pub search: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    50
}

pub async fn list_users(
    State(state): State<AppState>,
    user: SessionUser,
    Query(query): Query<ListUsersQuery>,
) -> AppResult<Json<Vec<queries::UserListRow>>> {
    extractors::require_any_hub_admin(&state.pool, user.user_id).await?;

    let users = queries::list_users(
        &state.pool,
        query.search.as_deref(),
        query.limit.min(100),
        query.offset,
    )
    .await?;

    Ok(Json(users))
}

pub async fn get_user(
    State(state): State<AppState>,
    user: SessionUser,
    Path(id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    extractors::require_any_hub_admin(&state.pool, user.user_id).await?;

    let detail = queries::get_user_detail(&state.pool, id)
        .await?
        .ok_or(AppError::NotFound)?;
    let roles = queries::get_user_roles(&state.pool, id).await?;
    let external = crate::account::queries::get_external_accounts(&state.pool, id).await?;
    let username_history = crate::account::queries::get_username_history(&state.pool, id).await?;

    Ok(Json(serde_json::json!({
        "user": detail,
        "roles": roles,
        "external_accounts": external,
        "username_history": username_history,
    })))
}

#[derive(Deserialize)]
pub struct LockRequest {
    pub locked: bool,
}

pub async fn lock_user(
    State(state): State<AppState>,
    user: SessionUser,
    Path(id): Path<Uuid>,
    Json(req): Json<LockRequest>,
) -> AppResult<()> {
    extractors::require_sys_admin(&state.pool, user.user_id).await?;

    sqlx::query("UPDATE users SET admin_locked = $1 WHERE id = $2")
        .bind(req.locked)
        .bind(id)
        .execute(&state.pool)
        .await?;

    if req.locked {
        crate::auth::session::invalidate_user_sessions(&state.pool, id).await?;
    }

    audit::log_action(
        &state.pool,
        Some(id),
        Some(user.user_id),
        if req.locked {
            audit::AuditAction::AdminLocked
        } else {
            audit::AuditAction::AdminUnlocked
        },
        serde_json::json!({}),
        None,
    )
    .await?;

    Ok(())
}

#[derive(Deserialize)]
pub struct SetNotesRequest {
    pub notes: String,
}

pub async fn set_notes(
    State(state): State<AppState>,
    user: SessionUser,
    Path(id): Path<Uuid>,
    Json(req): Json<SetNotesRequest>,
) -> AppResult<()> {
    extractors::require_any_hub_admin(&state.pool, user.user_id).await?;

    sqlx::query("UPDATE users SET admin_notes = $1 WHERE id = $2")
        .bind(&req.notes)
        .bind(id)
        .execute(&state.pool)
        .await?;

    audit::log_action(
        &state.pool,
        Some(id),
        Some(user.user_id),
        audit::AuditAction::AdminNotesChanged,
        serde_json::json!({ "notes": req.notes }),
        None,
    )
    .await?;

    Ok(())
}

#[derive(Deserialize)]
pub struct ModifyRolesRequest {
    pub action: RoleAction,
    pub role: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleAction {
    Add,
    Remove,
}

pub async fn modify_roles(
    State(state): State<AppState>,
    user: SessionUser,
    Path(id): Path<Uuid>,
    Json(req): Json<ModifyRolesRequest>,
) -> AppResult<()> {
    extractors::require_sys_admin(&state.pool, user.user_id).await?;

    let (action, changed) = match req.action {
        RoleAction::Add => {
            let changed = queries::add_role(&state.pool, id, &req.role).await?;
            (audit::AuditAction::RoleAdded, changed)
        }
        RoleAction::Remove => {
            let changed = queries::remove_role(&state.pool, id, &req.role).await?;
            (audit::AuditAction::RoleRemoved, changed)
        }
    };

    if changed {
        audit::log_action(
            &state.pool,
            Some(id),
            Some(user.user_id),
            action,
            serde_json::json!({ "role": req.role }),
            None,
        )
        .await?;
    }

    Ok(())
}

#[derive(Deserialize)]
pub struct AuditLogQuery {
    pub user_id: Option<Uuid>,
    pub action_type: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

pub async fn list_audit_logs(
    State(state): State<AppState>,
    user: SessionUser,
    Query(query): Query<AuditLogQuery>,
) -> AppResult<Json<Vec<audit::AuditLogRow>>> {
    extractors::require_any_hub_admin(&state.pool, user.user_id).await?;

    let logs = audit::query_logs(
        &state.pool,
        query.user_id,
        query.action_type.as_deref(),
        query.limit.min(100),
        query.offset,
    )
    .await?;

    Ok(Json(logs))
}

pub async fn list_servers(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Json<serde_json::Value>> {
    extractors::require_any_hub_admin(&state.pool, user.user_id).await?;

    let servers = queries::list_servers(&state.pool).await?;
    let cache = state.server_status_cache.read().await;

    let enriched: Vec<_> = servers
        .into_iter()
        .map(|s| {
            let status = cache.get(&s.id).cloned();
            serde_json::json!({
                "server": s,
                "status": status,
            })
        })
        .collect();

    Ok(Json(serde_json::json!(enriched)))
}

pub async fn get_hwid_associations(
    State(state): State<AppState>,
    user: SessionUser,
    Path(target_user_id): Path<Uuid>,
) -> AppResult<Json<Vec<crate::server::hwid::HwidAssociation>>> {
    extractors::require_sys_admin(&state.pool, user.user_id).await?;

    let associations =
        crate::server::hwid::get_shared_hwid_users(&state.pool, target_user_id).await?;

    Ok(Json(associations))
}
