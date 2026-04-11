use chrono::Utc;
use futures_util::TryStreamExt;
use mongodb::Database;
use mongodb::bson::{doc, oid::ObjectId};
use rand::RngCore;
use uuid::Uuid;

use crate::db::{self, HwidDoc, HwidUserEntry};
use crate::error::AppResult;

/// Look up or create an HWID record, and link it to the user.
pub async fn get_or_add_hwid(
    db: &Database,
    user_id: Uuid,
    client_data: &[u8],
) -> AppResult<ObjectId> {
    let client_bin = db::binary(client_data.to_vec());
    let value_bin = db::binary(generate_hwid_value().to_vec());
    let now = Utc::now();

    let hwids = db::hwids(db);
    hwids
        .update_one(
            doc! { "client_data": client_bin.clone() },
            doc! {
                "$setOnInsert": {
                    "type_code": 1,
                    "client_data": client_bin.clone(),
                    "value": value_bin,
                    "users": [],
                }
            },
        )
        .upsert(true)
        .await?;

    let hwid_doc = hwids
        .find_one(doc! { "client_data": client_bin.clone() })
        .await?
        .ok_or_else(|| anyhow::anyhow!("hwid upsert failed to find document"))?;

    let hwid_id = hwid_doc.id.expect("hwid has _id after insert");
    let already_linked = hwid_doc.users.iter().any(|u| u.user_id == user_id);

    if !already_linked {
        let entry = HwidUserEntry {
            user_id,
            first_seen: now,
        };
        let entry_bson = mongodb::bson::to_bson(&entry)
            .map_err(|e| anyhow::anyhow!("bson serialize hwid entry: {e}"))?;
        hwids
            .update_one(
                doc! { "_id": hwid_id },
                doc! { "$push": { "users": entry_bson } },
            )
            .await?;
    }

    Ok(hwid_id)
}

fn generate_hwid_value() -> [u8; 32] {
    let mut value = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut value);
    value
}

/// Get all user IDs that share any HWID with the given user.
pub async fn get_shared_hwid_users(
    db: &Database,
    user_id: Uuid,
) -> AppResult<Vec<HwidAssociation>> {
    let cursor = db::hwids(db)
        .find(doc! { "users.user_id": user_id })
        .await?;
    let hwids: Vec<HwidDoc> = cursor.try_collect().await?;

    use std::collections::HashMap;
    let mut best: HashMap<Uuid, chrono::DateTime<Utc>> = HashMap::new();
    for h in &hwids {
        for u in &h.users {
            if u.user_id == user_id {
                continue;
            }
            best.entry(u.user_id)
                .and_modify(|t| {
                    if u.first_seen < *t {
                        *t = u.first_seen;
                    }
                })
                .or_insert(u.first_seen);
        }
    }

    if best.is_empty() {
        return Ok(Vec::new());
    }

    let other_ids: Vec<Uuid> = best.keys().copied().collect();
    let users_cursor = db::users(db)
        .find(doc! { "_id": { "$in": other_ids } })
        .await?;
    let users: Vec<crate::db::UserDoc> = users_cursor.try_collect().await?;

    Ok(users
        .into_iter()
        .map(|u| HwidAssociation {
            user_id: u.id,
            username: u.username,
            first_seen: best.get(&u.id).copied().unwrap_or_else(Utc::now),
        })
        .collect())
}

#[derive(serde::Serialize)]
pub struct HwidAssociation {
    pub user_id: Uuid,
    pub username: String,
    pub first_seen: chrono::DateTime<chrono::Utc>,
}
