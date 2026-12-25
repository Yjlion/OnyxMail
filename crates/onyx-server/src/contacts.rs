//! Address-book storage and the trusted-sender check.
//!
//! Contacts are written by clients (see `onyx_crypto::contact`): the server
//! keeps the signed card, whose email addresses it indexes, and an encrypted
//! card it cannot read. Together with the user's explicit allow-list, the
//! indexed addresses decide which senders skip the DMARC requirement.

use onyx_proto::{B64, StoredContact};
use sqlx::{SqliteConnection, SqlitePool};

use crate::error::Result;
use crate::replication as repl;

/// A contact row, as stored and replicated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContactRow {
    pub guid: String,
    pub uid: String,
    pub signed_card: String,
    pub signed_sig: B64,
    pub encrypted_card: B64,
    pub encrypted_sig: B64,
    pub updated_at: i64,
    pub hlc: i64,
}

type Raw = (i64, String, Vec<u8>, Vec<u8>, Vec<u8>, i64);

fn to_stored(r: Raw) -> StoredContact {
    StoredContact {
        id: r.0,
        signed_card: r.1,
        signed_sig: B64(r.2),
        encrypted_card: B64(r.3),
        encrypted_sig: B64(r.4),
        updated_at: r.5,
    }
}

pub async fn list(db: &SqlitePool, user_id: i64) -> Result<Vec<StoredContact>> {
    let rows: Vec<Raw> = sqlx::query_as(
        "SELECT id, signed_card, signed_sig, encrypted_card, encrypted_sig, updated_at
         FROM contacts WHERE user_id = ? ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(to_stored).collect())
}

/// Changes whenever the address book does. The highest version alone would
/// not: replication can bring a change that is older than the latest one.
pub async fn version(db: &SqlitePool, user_id: i64) -> Result<String> {
    let (n, last, sum): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(MAX(hlc), 0), COALESCE(SUM(hlc % 2147483647), 0)
         FROM contacts WHERE user_id = ?",
    )
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok(format!("\"{n}-{last}-{sum}\""))
}

/// The user's contacts that have `email`.
pub async fn by_email(db: &SqlitePool, user_id: i64, email: &str) -> Result<Vec<StoredContact>> {
    let rows: Vec<Raw> = sqlx::query_as(
        "SELECT id, signed_card, signed_sig, encrypted_card, encrypted_sig, updated_at
         FROM contacts WHERE user_id = ?1
           AND id IN (SELECT contact_id FROM contact_emails WHERE user_id = ?1 AND email = ?2)
         ORDER BY id",
    )
    .bind(user_id)
    .bind(crate::util::normalize_address(email))
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(to_stored).collect())
}

pub async fn get(
    conn: &mut SqliteConnection,
    user_id: i64,
    id: i64,
) -> Result<Option<StoredContact>> {
    let row: Option<Raw> = sqlx::query_as(
        "SELECT id, signed_card, signed_sig, encrypted_card, encrypted_sig, updated_at
         FROM contacts WHERE user_id = ? AND id = ?",
    )
    .bind(user_id)
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(to_stored))
}

/// (id, guid) of the user's contact with this id.
pub async fn guid_of(conn: &mut SqliteConnection, user_id: i64, id: i64) -> Result<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT guid FROM contacts WHERE user_id = ? AND id = ?")
            .bind(user_id)
            .bind(id)
            .fetch_optional(conn)
            .await?,
    )
}

/// The user's contact with this vCard UID, if any.
pub async fn id_by_uid(
    conn: &mut SqliteConnection,
    user_id: i64,
    uid: &str,
) -> Result<Option<i64>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM contacts WHERE user_id = ? AND uid = ? ORDER BY id LIMIT 1",
    )
    .bind(user_id)
    .bind(uid)
    .fetch_optional(conn)
    .await?)
}

/// Insert or replace (by guid) a contact and re-index its email addresses.
/// Returns the local id.
pub async fn upsert(conn: &mut SqliteConnection, user_id: i64, c: &ContactRow) -> Result<i64> {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO contacts (user_id, guid, uid, signed_card, signed_sig, encrypted_card, encrypted_sig, updated_at, hlc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(guid) DO UPDATE SET uid = excluded.uid, signed_card = excluded.signed_card,
            signed_sig = excluded.signed_sig, encrypted_card = excluded.encrypted_card,
            encrypted_sig = excluded.encrypted_sig, updated_at = excluded.updated_at, hlc = excluded.hlc
         RETURNING id",
    )
    .bind(user_id)
    .bind(&c.guid)
    .bind(&c.uid)
    .bind(&c.signed_card)
    .bind(&c.signed_sig.0)
    .bind(&c.encrypted_card.0)
    .bind(&c.encrypted_sig.0)
    .bind(c.updated_at)
    .bind(c.hlc)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM contact_emails WHERE contact_id = ?")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    for e in onyx_crypto::contact::card_emails(&c.signed_card) {
        sqlx::query("INSERT INTO contact_emails (contact_id, user_id, email) VALUES (?, ?, ?)")
            .bind(id)
            .bind(user_id)
            .bind(e)
            .execute(&mut *conn)
            .await?;
    }
    Ok(id)
}

/// Delete a contact by guid; returns the owner if it existed.
pub async fn delete(conn: &mut SqliteConnection, guid: &str) -> Result<Option<i64>> {
    Ok(
        sqlx::query_scalar("DELETE FROM contacts WHERE guid = ? RETURNING user_id")
            .bind(guid)
            .fetch_optional(conn)
            .await?,
    )
}

/// The full row of a contact, for replication.
pub async fn row(conn: &mut SqliteConnection, guid: &str) -> Result<Option<(String, ContactRow)>> {
    #[allow(clippy::type_complexity)]
    let r: Option<(String, String, String, Vec<u8>, Vec<u8>, Vec<u8>, i64, i64)> = sqlx::query_as(
        "SELECT u.guid, c.uid, c.signed_card, c.signed_sig, c.encrypted_card, c.encrypted_sig, c.updated_at, c.hlc
         FROM contacts c JOIN users u ON u.id = c.user_id WHERE c.guid = ?",
    )
    .bind(guid)
    .fetch_optional(conn)
    .await?;
    Ok(r.map(|r| {
        (
            r.0,
            ContactRow {
                guid: guid.to_string(),
                uid: r.1,
                signed_card: r.2,
                signed_sig: B64(r.3),
                encrypted_card: B64(r.4),
                encrypted_sig: B64(r.5),
                updated_at: r.6,
                hlc: r.7,
            },
        )
    }))
}

/// Log a contact for the peer (inside the change's transaction).
pub async fn log_put(conn: &mut SqliteConnection, guid: &str) -> Result<()> {
    if let Some((user, row)) = row(conn, guid).await? {
        repl::log(
            conn,
            &repl::Op::ContactPut(Box::new(repl::ContactPut { user, row })),
        )
        .await?;
    }
    Ok(())
}

/// The user's always-accepted sender patterns.
pub async fn allow_list(db: &SqlitePool, user_id: i64) -> Result<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT pattern FROM sender_allow WHERE user_id = ? ORDER BY pattern")
            .bind(user_id)
            .fetch_all(db)
            .await?,
    )
}

/// Normalise an allow-list entry: `name@example.com` or `@example.com`
/// (a bare domain is taken as `@domain`). `None` if it is not one.
pub fn normalize_pattern(p: &str) -> Option<String> {
    let p = p
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_lowercase();
    let (local, domain) = match p.rsplit_once('@') {
        Some((l, d)) => (l.to_string(), d.to_string()),
        None => (String::new(), p.clone()),
    };
    let domain_ok = domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if !domain_ok || local.contains(char::is_whitespace) || local.contains('@') {
        return None;
    }
    Some(format!("{local}@{domain}"))
}

/// Whether `user_id` trusts mail from `from` (a bare address): it is one of
/// their contacts' addresses, or matches their allow-list.
pub async fn sender_trusted(db: &SqlitePool, user_id: i64, from: &str) -> Result<bool> {
    let from = crate::util::normalize_address(from);
    let Some((_, domain)) = from.rsplit_once('@') else {
        return Ok(false);
    };
    let n: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM contact_emails WHERE user_id = ?1 AND email = ?2)
              + (SELECT COUNT(*) FROM sender_allow WHERE user_id = ?1 AND (pattern = ?2 OR pattern = ?3))",
    )
    .bind(user_id)
    .bind(&from)
    .bind(format!("@{domain}"))
    .fetch_one(db)
    .await?;
    Ok(n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert_eq!(
            normalize_pattern(" Bob@Example.COM ").as_deref(),
            Some("bob@example.com")
        );
        assert_eq!(
            normalize_pattern("example.com").as_deref(),
            Some("@example.com")
        );
        assert_eq!(
            normalize_pattern("@sub.example.com").as_deref(),
            Some("@sub.example.com")
        );
        assert_eq!(normalize_pattern("<a@b.co>").as_deref(), Some("a@b.co"));
        for bad in [
            "",
            "@",
            "localhost",
            "a@b",
            "a b@c.d",
            "a@-.",
            "x@.com",
            "x@exa mple.com",
        ] {
            assert_eq!(normalize_pattern(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn older_changes_change_the_version() {
        let db = crate::db::open_memory().await;
        let mut conn = db.acquire().await.unwrap();
        let uid = crate::store::create_user_tx(&mut conn, "g1", "me@x.test", false, 0)
            .await
            .unwrap();
        drop(conn);
        let now = 1_790_000_000_000i64 << 16;
        let mut seen = vec![version(&db, uid).await.unwrap()];
        for sql in [
            "INSERT INTO contacts VALUES (1, ?1, 'a', 'a', '', '', '', '', 0, ?2 - 900)",
            "INSERT INTO contacts VALUES (2, ?1, 'b', 'b', '', '', '', '', 0, ?2)",
            // Another server's change, made before the one above.
            "UPDATE contacts SET hlc = ?2 - 500 WHERE id = 1 AND user_id = ?1",
            "DELETE FROM contacts WHERE id = 1 AND user_id = ?1 AND ?2 > 0",
        ] {
            sqlx::query(sql)
                .bind(uid)
                .bind(now)
                .execute(&db)
                .await
                .unwrap();
            let v = version(&db, uid).await.unwrap();
            assert!(!seen.contains(&v), "{sql}");
            assert_eq!(v, version(&db, uid).await.unwrap());
            seen.push(v);
        }
    }

    #[tokio::test]
    async fn trusted_senders() {
        let db = crate::db::open_memory().await;
        let mut conn = db.acquire().await.unwrap();
        let uid = crate::store::create_user_tx(&mut conn, "g1", "me@x.test", false, 0)
            .await
            .unwrap();
        let c = onyx_crypto::contact::Contact::new("Zoë", vec!["Zoe@Friend.test".into()]);
        upsert(
            &mut conn,
            uid,
            &ContactRow {
                guid: "c1".into(),
                uid: c.uid.clone(),
                signed_card: c.signed_vcard(),
                signed_sig: B64(vec![]),
                encrypted_card: B64(vec![]),
                encrypted_sig: B64(vec![]),
                updated_at: 0,
                hlc: 0,
            },
        )
        .await
        .unwrap();
        sqlx::query("INSERT INTO sender_allow (user_id, pattern) VALUES (?, '@bank.test'), (?, 'boss@work.test')")
            .bind(uid)
            .bind(uid)
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        for (from, ok) in [
            ("zoe@friend.test", true),
            ("ZOE@FRIEND.TEST", true),
            ("other@friend.test", false),
            ("alerts@bank.test", true),
            ("x@evilbank.test", false),
            ("boss@work.test", true),
            ("intern@work.test", false),
            ("nobody", false),
        ] {
            assert_eq!(sender_trusted(&db, uid, from).await.unwrap(), ok, "{from}");
        }
        assert!(
            !sender_trusted(&db, uid + 1, "zoe@friend.test")
                .await
                .unwrap()
        );
        // Deleting the contact removes its addresses.
        let mut conn = db.acquire().await.unwrap();
        assert_eq!(delete(&mut conn, "c1").await.unwrap(), Some(uid));
        drop(conn);
        assert!(!sender_trusted(&db, uid, "zoe@friend.test").await.unwrap());
    }
}
