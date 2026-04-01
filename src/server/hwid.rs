use rand::RngCore;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppResult;

/// Look up or create an HWID record, and link it to the user.
/// Returns the hwid row ID.
pub async fn get_or_add_hwid(
    pool: &PgPool,
    user_id: Uuid,
    client_data: &[u8],
) -> AppResult<i64> {
    let hwid_id = sqlx::query_scalar::<_, i64>(
        r#"
        INSERT INTO hwids (client_data, value)
        VALUES ($1, $2)
        ON CONFLICT (client_data) DO UPDATE SET client_data = EXCLUDED.client_data
        RETURNING id
        "#,
    )
    .bind(client_data)
    .bind(&generate_hwid_value()[..])
    .fetch_one(pool)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO hwid_users (hwid_id, user_id)
        VALUES ($1, $2)
        ON CONFLICT (hwid_id, user_id) DO NOTHING
        "#,
    )
    .bind(hwid_id)
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(hwid_id)
}

fn generate_hwid_value() -> [u8; 32] {
    let mut value = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut value);
    value
}

/// Get all user IDs that share any HWID with the given user.
pub async fn get_shared_hwid_users(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<HwidAssociation>> {
    let rows = sqlx::query_as::<_, HwidAssociation>(
        r#"
        SELECT DISTINCT hu2.user_id, u.username, hu2.first_seen
        FROM hwid_users hu1
        JOIN hwid_users hu2 ON hu1.hwid_id = hu2.hwid_id
        JOIN users u ON u.id = hu2.user_id
        WHERE hu1.user_id = $1 AND hu2.user_id != $1
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct HwidAssociation {
    pub user_id: Uuid,
    pub username: String,
    pub first_seen: chrono::DateTime<chrono::Utc>,
}
