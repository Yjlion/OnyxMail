//! Masked email: a separate address for each website or service, so a leak
//! or spam can be traced and stopped by turning that one address off.
//!
//! Addresses look like `word.word123@domain`, are created on request, and
//! carry a state (see `onyx_proto::masked_state`) that decides what happens
//! to mail sent to them. What a masked address is for is an encrypted label
//! the server cannot read.

use onyx_proto::{B64, MaskedAddress, masked_state as ms};
use rand::Rng;
use sqlx::{SqliteConnection, SqlitePool};

use crate::error::Result;
use crate::replication as repl;
use crate::util::{normalize_address, now};

/// Unused pending addresses are deleted after this long.
pub const PENDING_TTL: i64 = 24 * 3600;

/// A masked address row, as stored and replicated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MaskedRow {
    pub guid: String,
    pub address: String,
    pub state: String,
    #[serde(default)]
    pub label: Option<B64>,
    pub created_at: i64,
    #[serde(default)]
    pub last_message_at: Option<i64>,
    pub hlc: i64,
}

type Raw = (i64, String, String, Option<Vec<u8>>, i64, Option<i64>);

fn to_api(r: Raw) -> MaskedAddress {
    MaskedAddress {
        id: r.0,
        address: r.1,
        state: r.2,
        label: r.3.map(B64),
        created_at: r.4,
        last_message_at: r.5,
    }
}

pub async fn list(db: &SqlitePool, user_id: i64) -> Result<Vec<MaskedAddress>> {
    let rows: Vec<Raw> = sqlx::query_as(
        "SELECT id, address, state, label, created_at, last_message_at
         FROM masked_addresses WHERE user_id = ? ORDER BY created_at DESC, id DESC",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(to_api).collect())
}

pub async fn get(
    conn: &mut SqliteConnection,
    user_id: i64,
    id: i64,
) -> Result<Option<MaskedAddress>> {
    let row: Option<Raw> = sqlx::query_as(
        "SELECT id, address, state, label, created_at, last_message_at
         FROM masked_addresses WHERE user_id = ? AND id = ?",
    )
    .bind(user_id)
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(to_api))
}

/// Whether `addr` is (or was) a masked address of anyone.
pub async fn exists(db: &SqlitePool, addr: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar::<_, i64>("SELECT 1 FROM masked_addresses WHERE address = ?")
            .bind(normalize_address(addr))
            .fetch_optional(db)
            .await?
            .is_some(),
    )
}

/// (owner, state) of a masked address.
pub async fn lookup(db: &SqlitePool, addr: &str) -> Result<Option<(i64, String)>> {
    Ok(
        sqlx::query_as("SELECT user_id, state FROM masked_addresses WHERE address = ?")
            .bind(normalize_address(addr))
            .fetch_optional(db)
            .await?,
    )
}

/// The user's masked addresses that may be used as From: all but deleted
/// ones (replying from a disabled address must not reveal the real one).
pub async fn sendable(db: &SqlitePool, user_id: i64) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT address FROM masked_addresses WHERE user_id = ? AND state != 'deleted'",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

/// Mail arrived for `addr`: if it is a masked address, note the time and
/// turn a pending address on. Returns its state before (None if not masked).
pub async fn record_delivery(db: &SqlitePool, addr: &str) -> Result<Option<String>> {
    let addr = normalize_address(addr);
    let Some((_, state)) = lookup(db, &addr).await? else {
        return Ok(None);
    };
    let mut tx = db.begin().await?;
    let new_state = if state == ms::PENDING {
        ms::ENABLED
    } else {
        state.as_str()
    };
    let guid: Option<String> = sqlx::query_scalar(
        "UPDATE masked_addresses SET state = ?, last_message_at = ?, hlc = ? WHERE address = ? RETURNING guid",
    )
    .bind(new_state)
    .bind(now())
    .bind(repl::hlc_now())
    .bind(&addr)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(g) = guid {
        log_put(&mut tx, &g).await?;
    }
    tx.commit().await?;
    Ok(Some(state))
}

const WORDS: &[&str] = &[
    "acorn", "amber", "anchor", "apple", "arrow", "aspen", "atlas", "autumn", "badge", "bamboo",
    "basil", "beacon", "berry", "birch", "blossom", "bramble", "breeze", "brook", "cactus",
    "canyon", "cedar", "cherry", "cinder", "citrus", "clover", "cobalt", "comet", "coral",
    "cotton", "crane", "crystal", "dahlia", "delta", "dune", "ember", "falcon", "fern", "fjord",
    "flint", "forest", "fossil", "galaxy", "garnet", "ginger", "glacier", "granite", "harbor",
    "hazel", "heron", "hollow", "honey", "indigo", "iris", "island", "ivory", "jade", "jasper",
    "juniper", "kelp", "kestrel", "lagoon", "lantern", "laurel", "lemon", "lilac", "linen",
    "lotus", "lunar", "magnet", "mango", "maple", "marble", "meadow", "mesa", "mint", "misty",
    "nectar", "nimbus", "nutmeg", "oasis", "ocean", "olive", "onyx", "orbit", "orchid", "otter",
    "pebble", "pepper", "pine", "pixel", "plume", "polar", "poppy", "prairie", "quartz", "quill",
    "raven", "reef", "ripple", "river", "robin", "saffron", "sage", "salt", "sequoia", "shadow",
    "silver", "sparrow", "spruce", "summit", "sunny", "tango", "thistle", "thunder", "tidal",
    "timber", "topaz", "tulip", "tundra", "velvet", "violet", "walnut", "willow", "winter",
    "zephyr", "zinnia",
];

/// A fresh random address on `domain`.
pub fn random_address(domain: &str) -> String {
    let mut rng = rand::thread_rng();
    let a = WORDS[rng.gen_range(0..WORDS.len())];
    let mut b = WORDS[rng.gen_range(0..WORDS.len())];
    while b == a {
        b = WORDS[rng.gen_range(0..WORDS.len())];
    }
    let n: u32 = rng.gen_range(100..10_000);
    format!("{a}.{b}{n}@{domain}")
}

/// Create a masked address for `user_id`, unused by anyone.
pub async fn create(
    st: &crate::state::AppState,
    user_id: i64,
    state: &str,
    label: Option<B64>,
) -> Result<MaskedAddress> {
    let domain = st.cfg.masked_domain().to_string();
    for _ in 0..20 {
        let addr = random_address(&domain);
        if crate::store::user_by_address(&st.db, &addr)
            .await?
            .is_some()
            || exists(&st.db, &addr).await?
        {
            continue;
        }
        let mut tx = st.db.begin().await?;
        let row = MaskedRow {
            guid: repl::new_guid(),
            address: addr,
            state: state.to_string(),
            label,
            created_at: now(),
            last_message_at: None,
            hlc: repl::hlc_now(),
        };
        let id = upsert(&mut tx, user_id, &row).await?;
        log_put(&mut tx, &row.guid).await?;
        let m = get(&mut tx, user_id, id)
            .await?
            .ok_or(crate::error::Error::NotFound)?;
        tx.commit().await?;
        return Ok(m);
    }
    Err(crate::error::Error::Conflict(
        "could not find a free address; try again".into(),
    ))
}

/// Change the state and/or label of a user's masked address.
pub async fn update(
    db: &SqlitePool,
    user_id: i64,
    id: i64,
    state: Option<&str>,
    label: Option<B64>,
) -> Result<Option<MaskedAddress>> {
    let mut tx = db.begin().await?;
    let guid: Option<String> = sqlx::query_scalar(
        "UPDATE masked_addresses SET state = COALESCE(?, state), label = COALESCE(?, label), hlc = ?
         WHERE user_id = ? AND id = ? RETURNING guid",
    )
    .bind(state)
    .bind(label.map(|l| l.0))
    .bind(repl::hlc_now())
    .bind(user_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(guid) = guid else {
        return Ok(None);
    };
    log_put(&mut tx, &guid).await?;
    let m = get(&mut tx, user_id, id).await?;
    tx.commit().await?;
    Ok(m)
}

/// Delete pending addresses that got no mail within [`PENDING_TTL`].
pub async fn sweep_pending(db: &SqlitePool) -> Result<u64> {
    let mut tx = db.begin().await?;
    let guids: Vec<String> = sqlx::query_scalar(
        "UPDATE masked_addresses SET state = 'deleted', hlc = ?
         WHERE state = 'pending' AND last_message_at IS NULL AND created_at < ? RETURNING guid",
    )
    .bind(repl::hlc_now())
    .bind(now() - PENDING_TTL)
    .fetch_all(&mut *tx)
    .await?;
    for g in &guids {
        log_put(&mut tx, g).await?;
    }
    tx.commit().await?;
    Ok(guids.len() as u64)
}

/// Insert or replace (by guid) a masked address. Returns the local id.
pub async fn upsert(conn: &mut SqliteConnection, user_id: i64, r: &MaskedRow) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "INSERT INTO masked_addresses (guid, user_id, address, state, label, created_at, last_message_at, hlc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(guid) DO UPDATE SET state = excluded.state, label = excluded.label,
            last_message_at = MAX(COALESCE(last_message_at, 0), COALESCE(excluded.last_message_at, 0)),
            hlc = excluded.hlc
         RETURNING id",
    )
    .bind(&r.guid)
    .bind(user_id)
    .bind(normalize_address(&r.address))
    .bind(&r.state)
    .bind(r.label.as_ref().map(|l| &l.0))
    .bind(r.created_at)
    .bind(r.last_message_at)
    .bind(r.hlc)
    .fetch_one(conn)
    .await?)
}

/// The full row and owner guid of a masked address, for replication.
pub async fn row(conn: &mut SqliteConnection, guid: &str) -> Result<Option<(String, MaskedRow)>> {
    #[allow(clippy::type_complexity)]
    let r: Option<(
        String,
        String,
        String,
        Option<Vec<u8>>,
        i64,
        Option<i64>,
        i64,
    )> = sqlx::query_as(
        "SELECT u.guid, m.address, m.state, m.label, m.created_at, m.last_message_at, m.hlc
             FROM masked_addresses m JOIN users u ON u.id = m.user_id WHERE m.guid = ?",
    )
    .bind(guid)
    .fetch_optional(conn)
    .await?;
    Ok(r.map(|r| {
        (
            r.0,
            MaskedRow {
                guid: guid.to_string(),
                address: r.1,
                state: r.2,
                label: r.3.map(B64),
                created_at: r.4,
                last_message_at: r.5,
                hlc: r.6,
            },
        )
    }))
}

pub async fn log_put(conn: &mut SqliteConnection, guid: &str) -> Result<()> {
    if let Some((user, row)) = row(conn, guid).await? {
        repl::log(
            conn,
            &repl::Op::MaskedPut(Box::new(repl::MaskedPut { user, row })),
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_look_right() {
        for _ in 0..200 {
            let a = random_address("onyx.test");
            let (local, domain) = a.split_once('@').unwrap();
            assert_eq!(domain, "onyx.test");
            let (w1, rest) = local.split_once('.').unwrap();
            assert!(WORDS.contains(&w1));
            let digits = rest.trim_start_matches(|c: char| c.is_ascii_lowercase());
            let w2 = &rest[..rest.len() - digits.len()];
            assert!(WORDS.contains(&w2) && w2 != w1, "{a}");
            assert!((3..=4).contains(&digits.len()), "{a}");
            assert!(onyx_smtpd::valid_address(&a), "{a}");
        }
    }
}
