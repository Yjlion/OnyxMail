//! Small per-user objects written by clients: learned keys, calendars,
//! events and push subscriptions.
//!
//! All of them live in one table and replicate the same way: the whole row
//! is sent on every change and the newest write wins. Deleting an object
//! empties it but keeps the row, so a client (and the other replica) can
//! tell a deleted object from one it has never seen.

use onyx_proto::B64;
use serde::{Deserialize, Serialize};
use sqlx::{SqliteConnection, SqlitePool};

use crate::error::{Error, Result};
use crate::replication as repl;
use crate::store;
use crate::util::now;

/// What an item is. The names are stored and replicated.
pub mod kind {
    /// A correspondent's key learned from their mail (opaque).
    pub const PEER_KEY: &str = "peer-key";
    /// A browser that gets notifications.
    pub const PUSH: &str = "push";
    pub const CALENDAR: &str = "calendar";
    /// `parent` is the tag of the calendar.
    pub const EVENT: &str = "event";
}

/// How long the row of a deleted item is kept.
const TOMBSTONE_DAYS: i64 = 90;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
pub struct Item {
    // (`Op` already uses "kind" for its own.)
    #[serde(rename = "item")]
    pub kind: String,
    pub tag: String,
    #[serde(default)]
    pub parent: String,
    #[serde(with = "b64_vec")]
    pub data: Vec<u8>,
    #[serde(default)]
    pub starts_at: Option<i64>,
    #[serde(default)]
    pub ends_at: Option<i64>,
    /// Position in the user's change sequence; local to each node.
    #[serde(skip)]
    pub modseq: i64,
    pub updated_at: i64,
    pub hlc: i64,
}

mod b64_vec {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        B64(v.to_vec()).serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        B64::deserialize(d).map(|b| b.0)
    }
}

impl Item {
    pub fn new(kind: &str, parent: &str, tag: &str, data: Vec<u8>) -> Self {
        Self {
            kind: kind.into(),
            tag: tag.into(),
            parent: parent.into(),
            data,
            ..Default::default()
        }
    }

    pub fn deleted(&self) -> bool {
        self.data.is_empty()
    }
}

/// An item with its owner, for replication.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemPut {
    /// Owner's guid.
    pub user: String,
    #[serde(flatten)]
    pub item: Item,
}

impl ItemPut {
    /// Identifies the item on both nodes.
    pub fn key(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.user, self.item.kind, self.item.parent, self.item.tag
        )
    }
}

pub async fn get(
    conn: &mut SqliteConnection,
    user_id: i64,
    kind: &str,
    parent: &str,
    tag: &str,
) -> Result<Option<Item>> {
    Ok(sqlx::query_as("SELECT kind, tag, parent, data, starts_at, ends_at, modseq, updated_at, hlc FROM items WHERE user_id = ? AND kind = ? AND parent = ? AND tag = ?")
    .bind(user_id)
    .bind(kind)
    .bind(parent)
    .bind(tag)
    .fetch_optional(conn)
    .await?)
}

/// The live items of a kind below `parent`.
pub async fn list(db: &SqlitePool, user_id: i64, kind: &str, parent: &str) -> Result<Vec<Item>> {
    Ok(sqlx::query_as(
        "SELECT kind, tag, parent, data, starts_at, ends_at, modseq, updated_at, hlc FROM items
         WHERE user_id = ? AND kind = ? AND parent = ? AND length(data) > 0 ORDER BY id",
    )
    .bind(user_id)
    .bind(kind)
    .bind(parent)
    .fetch_all(db)
    .await?)
}

/// Live items below `parent` that touch the time from `from` to `to`.
pub async fn in_range(
    db: &SqlitePool,
    user_id: i64,
    kind: &str,
    parent: &str,
    from: i64,
    to: i64,
) -> Result<Vec<Item>> {
    Ok(sqlx::query_as(
        "SELECT kind, tag, parent, data, starts_at, ends_at, modseq, updated_at, hlc FROM items
         WHERE user_id = ? AND kind = ? AND parent = ? AND length(data) > 0
           AND starts_at < ? AND (ends_at IS NULL OR ends_at >= ?) ORDER BY id",
    )
    .bind(user_id)
    .bind(kind)
    .bind(parent)
    .bind(to)
    .bind(from)
    .fetch_all(db)
    .await?)
}

/// Live items below `parent` whose tag starts with `prefix` (letters,
/// digits and "-").
pub async fn with_prefix(
    db: &SqlitePool,
    user_id: i64,
    kind: &str,
    parent: &str,
    prefix: &str,
) -> Result<Vec<Item>> {
    Ok(sqlx::query_as(
        "SELECT kind, tag, parent, data, starts_at, ends_at, modseq, updated_at, hlc FROM items
         WHERE user_id = ? AND kind = ? AND parent = ? AND length(data) > 0
           AND tag >= ? AND tag < ? || '~' ORDER BY id",
    )
    .bind(user_id)
    .bind(kind)
    .bind(parent)
    .bind(prefix)
    .bind(prefix)
    .fetch_all(db)
    .await?)
}

/// Items below `parent` changed after `since`, deleted ones too.
pub async fn changed(
    db: &SqlitePool,
    user_id: i64,
    kind: &str,
    parent: &str,
    since: i64,
) -> Result<Vec<Item>> {
    Ok(sqlx::query_as(
        "SELECT kind, tag, parent, data, starts_at, ends_at, modseq, updated_at, hlc FROM items
         WHERE user_id = ? AND kind = ? AND parent = ? AND modseq > ? ORDER BY modseq",
    )
    .bind(user_id)
    .bind(kind)
    .bind(parent)
    .bind(since)
    .fetch_all(db)
    .await?)
}

/// Number of live items of a kind, over all parents.
pub async fn count(conn: &mut SqliteConnection, user_id: i64, kind: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM items WHERE user_id = ? AND kind = ? AND length(data) > 0",
    )
    .bind(user_id)
    .bind(kind)
    .fetch_one(conn)
    .await?)
}

/// Write the row as given, under a new change number.
async fn write(conn: &mut SqliteConnection, user_id: i64, it: &Item) -> Result<i64> {
    let modseq = store::bump_modseq(conn, user_id).await?;
    let remind_at = match it.kind.as_str() {
        kind::EVENT => crate::reminders::next(&it.data, now()).map(|(at, _)| at),
        _ => None,
    };
    sqlx::query(
        "INSERT INTO items (user_id, kind, tag, parent, data, starts_at, ends_at, modseq, updated_at, hlc, remind_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(user_id, kind, parent, tag) DO UPDATE SET data = excluded.data,
            starts_at = excluded.starts_at, ends_at = excluded.ends_at, modseq = excluded.modseq,
            updated_at = excluded.updated_at, hlc = excluded.hlc, remind_at = excluded.remind_at",
    )
    .bind(user_id)
    .bind(&it.kind)
    .bind(&it.tag)
    .bind(&it.parent)
    .bind(&it.data)
    .bind(it.starts_at)
    .bind(it.ends_at)
    .bind(modseq)
    .bind(it.updated_at)
    .bind(it.hlc)
    .bind(remind_at)
    .execute(conn)
    .await?;
    Ok(modseq)
}

/// Store an item (empty data deletes it) and log it for the peer. Returns
/// the user's new change number.
pub async fn put(conn: &mut SqliteConnection, user_id: i64, mut it: Item) -> Result<i64> {
    it.updated_at = now();
    it.hlc = repl::hlc_now();
    let modseq = write(conn, user_id, &it).await?;
    let user = store::user_guid(conn, user_id).await?;
    let op = repl::Op::ItemPut(Box::new(ItemPut { user, item: it }));
    repl::log(conn, &op).await?;
    Ok(modseq)
}

/// Delete everything of one kind.
pub async fn delete_kind(conn: &mut SqliteConnection, user_id: i64, kind: &str) -> Result<()> {
    let tags: Vec<(String, String)> = sqlx::query_as(
        "SELECT parent, tag FROM items WHERE user_id = ? AND kind = ? AND length(data) > 0",
    )
    .bind(user_id)
    .bind(kind)
    .fetch_all(&mut *conn)
    .await?;
    for (parent, tag) in tags {
        delete(conn, user_id, kind, &parent, &tag).await?;
    }
    Ok(())
}

/// Delete an item; `NotFound` if there is none.
pub async fn delete(
    conn: &mut SqliteConnection,
    user_id: i64,
    kind: &str,
    parent: &str,
    tag: &str,
) -> Result<i64> {
    get(conn, user_id, kind, parent, tag)
        .await?
        .filter(|i| !i.deleted())
        .ok_or(Error::NotFound)?;
    put(conn, user_id, Item::new(kind, parent, tag, Vec::new())).await
}

/// Apply an item from the peer; returns the new change number if it was
/// newer than ours.
pub async fn apply(conn: &mut SqliteConnection, user_id: i64, it: &Item) -> Result<Option<i64>> {
    let cur = get(conn, user_id, &it.kind, &it.parent, &it.tag).await?;
    if cur.is_some_and(|c| c.hlc >= it.hlc) {
        return Ok(None);
    }
    Ok(Some(write(conn, user_id, it).await?))
}

/// Empty every item of an account that is being reset: they were encrypted
/// to, or signed with, the old key.
pub async fn wipe(conn: &mut SqliteConnection, user_id: i64, hlc: i64) -> Result<()> {
    let modseq = store::bump_modseq(conn, user_id).await?;
    sqlx::query(
        "UPDATE items SET data = x'', remind_at = NULL, starts_at = NULL, ends_at = NULL, modseq = ?, updated_at = ?, hlc = max(hlc, ?)
         WHERE user_id = ?",
    )
    .bind(modseq)
    .bind(now())
    .bind(hlc)
    .bind(user_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// One page of all items (deleted ones too), for a resync.
pub async fn page(
    conn: &mut SqliteConnection,
    after: i64,
    limit: i64,
) -> Result<Vec<(i64, ItemPut)>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        guid: String,
        #[sqlx(flatten)]
        item: Item,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.id, u.guid, i.kind, i.tag, i.parent, i.data, i.starts_at, i.ends_at, i.modseq, i.updated_at, i.hlc
         FROM items i JOIN users u ON u.id = i.user_id WHERE i.id > ? ORDER BY i.id LIMIT ?",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.id,
                ItemPut {
                    user: r.guid,
                    item: r.item,
                },
            )
        })
        .collect())
}

/// Forget items deleted long ago.
pub async fn prune(db: &SqlitePool) -> Result<u64> {
    Ok(
        sqlx::query("DELETE FROM items WHERE length(data) = 0 AND updated_at < ?")
            .bind(now() - TOMBSTONE_DAYS * 86400)
            .execute(db)
            .await?
            .rows_affected(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn newest_write_wins_and_deletes_can_be_undone() {
        let db = crate::db::open_memory().await;
        let mut c = db.acquire().await.unwrap();
        let uid = store::create_user_tx(&mut c, "g1", "me@x.test", false, 0)
            .await
            .unwrap();
        let k = kind::PEER_KEY;
        put(&mut c, uid, Item::new(k, "", "a", b"1".to_vec()))
            .await
            .unwrap();
        let mut old = Item::new(k, "", "a", b"old".to_vec());
        old.hlc = 1;
        assert_eq!(apply(&mut c, uid, &old).await.unwrap(), None);
        old.hlc = i64::MAX - 8;
        assert!(apply(&mut c, uid, &old).await.unwrap().is_some());
        delete(&mut c, uid, k, "", "a").await.unwrap();
        assert_eq!(count(&mut c, uid, k).await.unwrap(), 0);
        assert!(delete(&mut c, uid, k, "", "a").await.is_err());
        assert_eq!(page(&mut c, 0, 10).await.unwrap().len(), 1);
        put(&mut c, uid, Item::new(k, "", "a", b"2".to_vec()))
            .await
            .unwrap();
        assert_eq!(count(&mut c, uid, k).await.unwrap(), 1);
        wipe(&mut c, uid, 5).await.unwrap();
        assert_eq!(count(&mut c, uid, k).await.unwrap(), 0);
        drop(c);
        assert_eq!(list(&db, uid, k, "").await.unwrap(), vec![]);
        assert_eq!(prune(&db).await.unwrap(), 0);
    }
}
