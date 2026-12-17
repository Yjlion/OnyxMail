//! DMARC reports about our own domains, sent by other mail providers to the
//! `[dmarc_reports] addresses` (the `rua=`/`ruf=` targets of our DMARC
//! records). They are parsed on arrival and kept, unencrypted, for the admin
//! portal: they describe mail claiming to come from our domains, not the
//! users' own mail.
//!
//! - Aggregate (RUA, RFC 7489 §7.2): an XML document, usually gzip'ed or
//!   zipped, with message counts per sending IP and their SPF/DKIM results.
//! - Failure (RUF, RFC 6591): a `multipart/report` with a
//!   `message/feedback-report` part and the failing message's headers. Only
//!   the headers are kept, never a body.

use std::io::Read;

use anyhow::Result;
use mail_parser::MessageParser;
use onyx_proto::{
    DmarcAuth, DmarcDay, DmarcDomainStats, DmarcFailure, DmarcPolicy, DmarcQuery, DmarcRecord,
    DmarcReportDetail, DmarcReportInfo, DmarcSource, DmarcSummary,
};
use roxmltree::Node;
use sqlx::{AssertSqlSafe, SqlitePool};

use crate::config::Config;
use crate::util::now;

/// Largest decompressed report accepted (a zip bomb stops here).
const MAX_XML: u64 = 32 << 20;
const MAX_RECORDS: usize = 50_000;
const MAX_HEADERS: usize = 64 << 10;
const MAX_FEEDBACK: usize = 16 << 10;

#[derive(Debug, Default, PartialEq)]
pub struct Aggregate {
    pub org: String,
    pub email: String,
    pub report_id: String,
    pub domain: String,
    pub begin: i64,
    pub end: i64,
    pub policy: DmarcPolicy,
    pub records: Vec<DmarcRecord>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Failure {
    pub reporter: String,
    pub domain: String,
    pub source_ip: String,
    pub auth_failure: String,
    pub arrival: String,
    pub mail_from: String,
    pub report: String,
    pub headers: String,
}

#[derive(Debug, Default)]
pub struct Reports {
    pub aggregates: Vec<Aggregate>,
    pub failures: Vec<Failure>,
}

/// Find every report in a received message.
pub fn extract(raw: &[u8]) -> Reports {
    let mut out = Reports::default();
    let Some(msg) = MessageParser::new().parse(raw) else {
        return out;
    };
    let reporter = msg
        .from()
        .and_then(|f| f.first().and_then(|a| a.address().map(str::to_lowercase)))
        .unwrap_or_default();
    let mut feedback = None;
    let mut headers = None;
    for part in msg.root().parts() {
        if part.is_multipart() {
            continue;
        }
        let (ty, sub) = part
            .content_type()
            .map(|c| {
                (
                    c.ctype().to_ascii_lowercase(),
                    c.subtype().unwrap_or("").to_ascii_lowercase(),
                )
            })
            .unwrap_or_default();
        let name = part.attachment_name().unwrap_or("").to_ascii_lowercase();
        match (ty.as_str(), sub.as_str()) {
            ("message", "feedback-report") => {
                feedback = Some(lossy(&part.decoded(), MAX_FEEDBACK));
            }
            ("message", "rfc822" | "global") => headers = Some(header_block(part.raw_body())),
            ("text", "rfc822-headers") | ("message", "global-headers") => {
                headers = Some(lossy(&part.decoded(), MAX_HEADERS));
            }
            (_, sub) => {
                let candidate = [".xml", ".gz", ".zip"].iter().any(|e| name.ends_with(e))
                    || matches!(
                        sub,
                        "xml"
                            | "gzip"
                            | "x-gzip"
                            | "zip"
                            | "x-zip"
                            | "x-zip-compressed"
                            | "octet-stream"
                    );
                if candidate
                    && let Some(xml) = unpack(&part.decoded())
                    && let Some(a) = parse_aggregate(&xml)
                {
                    out.aggregates.push(a);
                }
            }
        }
    }
    if let Some(fb) = feedback
        && let Some(f) = parse_feedback(&fb, headers.unwrap_or_default(), reporter)
    {
        out.failures.push(f);
    }
    out
}

fn lossy(b: &[u8], max: usize) -> String {
    let mut s = String::from_utf8_lossy(&b[..b.len().min(max)]).into_owned();
    s.truncate(s.trim_end().len());
    s
}

/// The header section of a message.
fn header_block(raw: &[u8]) -> String {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    lossy(&raw[..end], MAX_HEADERS)
}

/// `Name: value` fields with continuation lines, names lower-cased.
fn fields(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

fn parse_feedback(report: &str, headers: String, reporter: String) -> Option<Failure> {
    let f = fields(report);
    let get = |k: &str| {
        f.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    if !get("feedback-type").eq_ignore_ascii_case("auth-failure") {
        return None;
    }
    let mut domain = get("reported-domain");
    if domain.is_empty() {
        // Fall back to the From: domain of the failing message.
        domain = fields(&headers)
            .into_iter()
            .find(|(k, _)| k == "from")
            .and_then(|(_, v)| {
                let v = v
                    .rsplit_once('<')
                    .map_or(v.as_str(), |(_, a)| a)
                    .to_string();
                crate::util::domain_of(&v).map(|d| d.trim_end_matches('>').to_string())
            })
            .unwrap_or_default();
    }
    if domain.is_empty() {
        return None;
    }
    let arrival = match get("arrival-date") {
        a if a.is_empty() => get("received-date"),
        a => a,
    };
    Some(Failure {
        reporter,
        domain: domain.to_lowercase(),
        source_ip: get("source-ip"),
        auth_failure: get("auth-failure").to_lowercase(),
        arrival,
        mail_from: get("original-mail-from"),
        report: report.to_string(),
        headers,
    })
}

/// gzip, zip or plain XML.
fn unpack(d: &[u8]) -> Option<Vec<u8>> {
    if d.starts_with(&[0x1f, 0x8b]) {
        read_limited(flate2::read::MultiGzDecoder::new(d))
    } else if d.starts_with(b"PK\x03\x04") {
        unzip_xml(d)
    } else {
        Some(d.to_vec())
    }
}

fn read_limited(r: impl Read) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    r.take(MAX_XML + 1).read_to_end(&mut v).ok()?;
    (v.len() as u64 <= MAX_XML).then_some(v)
}

fn u16_at(z: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_le_bytes(z.get(i..i + 2)?.try_into().ok()?) as usize)
}

fn u32_at(z: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(z.get(i..i + 4)?.try_into().ok()?) as usize)
}

/// The first `.xml` member of a zip archive (stored or deflated), read
/// through the central directory. Reporters send one file per archive.
fn unzip_xml(z: &[u8]) -> Option<Vec<u8>> {
    const EOCD: &[u8] = b"PK\x05\x06";
    const CENTRAL: &[u8] = b"PK\x01\x02";
    const LOCAL: &[u8] = b"PK\x03\x04";
    let last = z.len().checked_sub(22)?;
    let eocd = (last.saturating_sub(65_535)..=last)
        .rev()
        .find(|&i| &z[i..i + 4] == EOCD)?;
    let entries = u16_at(z, eocd + 10)?;
    let mut p = u32_at(z, eocd + 16)?;
    for _ in 0..entries {
        if z.get(p..p + 4)? != CENTRAL {
            return None;
        }
        let method = u16_at(z, p + 10)?;
        let csize = u32_at(z, p + 20)?;
        let (nlen, elen, clen) = (u16_at(z, p + 28)?, u16_at(z, p + 30)?, u16_at(z, p + 32)?);
        let local = u32_at(z, p + 42)?;
        let name = z.get(p + 46..p + 46 + nlen)?;
        p += 46 + nlen + elen + clen;
        if !name.to_ascii_lowercase().ends_with(b".xml") {
            continue;
        }
        if z.get(local..local + 4)? != LOCAL {
            return None;
        }
        let start = local + 30 + u16_at(z, local + 26)? + u16_at(z, local + 28)?;
        let data = z.get(start..start.checked_add(csize)?)?;
        return match method {
            0 if data.len() as u64 <= MAX_XML => Some(data.to_vec()),
            8 => read_limited(flate2::read::DeflateDecoder::new(data)),
            _ => None,
        };
    }
    None
}

fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn text(n: Option<Node>) -> String {
    n.and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .unwrap_or_default()
}

fn field(n: Node, name: &str) -> String {
    text(child(n, name))
}

/// Parse an aggregate report (RFC 7489 appendix C, and the DMARCbis
/// namespace, which uses the same element names).
pub fn parse_aggregate(xml: &[u8]) -> Option<Aggregate> {
    let s = std::str::from_utf8(xml)
        .ok()?
        .trim_start_matches('\u{feff}');
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 4_000_000,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(s, opts).ok()?;
    let root = doc.root_element();
    if root.tag_name().name() != "feedback" {
        return None;
    }
    let meta = child(root, "report_metadata")?;
    let range = child(meta, "date_range")?;
    let pp = child(root, "policy_published")?;
    let a = Aggregate {
        org: field(meta, "org_name"),
        email: field(meta, "email"),
        report_id: field(meta, "report_id"),
        domain: field(pp, "domain").to_lowercase(),
        begin: field(range, "begin").parse().ok()?,
        end: field(range, "end").parse().ok()?,
        policy: DmarcPolicy {
            adkim: field(pp, "adkim"),
            aspf: field(pp, "aspf"),
            p: field(pp, "p"),
            sp: field(pp, "sp"),
            pct: field(pp, "pct"),
        },
        records: root
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "record")
            .take(MAX_RECORDS)
            .filter_map(parse_record)
            .collect(),
    };
    (!a.report_id.is_empty() && !a.domain.is_empty()).then_some(a)
}

fn parse_record(rec: Node) -> Option<DmarcRecord> {
    let row = child(rec, "row")?;
    let pe = child(row, "policy_evaluated");
    let auth = child(rec, "auth_results")
        .map(|ar| {
            ar.children()
                .filter(|c| c.is_element())
                .map(|c| DmarcAuth {
                    method: c.tag_name().name().to_string(),
                    domain: field(c, "domain"),
                    result: field(c, "result"),
                    selector: field(c, "selector"),
                })
                .collect()
        })
        .unwrap_or_default();
    Some(DmarcRecord {
        source_ip: field(row, "source_ip"),
        count: field(row, "count").parse::<i64>().unwrap_or(0).max(0),
        disposition: pe.map(|p| field(p, "disposition")).unwrap_or_default(),
        dkim: pe.map(|p| field(p, "dkim")).unwrap_or_default(),
        spf: pe.map(|p| field(p, "spf")).unwrap_or_default(),
        header_from: child(rec, "identifiers")
            .map(|i| field(i, "header_from").to_lowercase())
            .unwrap_or_default(),
        auth,
    })
}

// ----- storage -----

/// Parse and store the reports in `raw`. Reports about domains that are not
/// ours are dropped. Returns (aggregate, failure) reports stored.
pub async fn ingest(db: &SqlitePool, cfg: &Config, raw: &[u8]) -> Result<(usize, usize)> {
    let r = extract(raw);
    let mut n = (0, 0);
    for a in r.aggregates {
        if !cfg.is_own_domain(&a.domain) {
            tracing::info!(
                domain = a.domain,
                org = a.org,
                "ignoring DMARC report about another domain"
            );
            continue;
        }
        if store_aggregate(db, &a).await? {
            n.0 += 1;
        }
    }
    for f in r.failures {
        if !cfg.is_own_domain(&f.domain) {
            tracing::info!(
                domain = f.domain,
                "ignoring DMARC failure report about another domain"
            );
            continue;
        }
        store_failure(db, &f).await?;
        n.1 += 1;
    }
    Ok(n)
}

/// Store the reports in mail sent to a report address. Problems are logged,
/// never returned: a reporter cannot fix a report we failed to read.
pub async fn receive(db: &SqlitePool, cfg: &Config, raw: &[u8]) {
    match ingest(db, cfg, raw).await {
        Ok((0, 0)) => tracing::info!("no DMARC report about our domains found in message"),
        Ok((a, f)) => tracing::info!(aggregate = a, failure = f, "stored DMARC reports"),
        Err(e) => tracing::warn!("storing DMARC reports: {e}"),
    }
}

/// False if the report was already stored (reporters resend).
async fn store_aggregate(db: &SqlitePool, a: &Aggregate) -> Result<bool> {
    let mut tx = db.begin().await?;
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT OR IGNORE INTO dmarc_aggregate
           (org, email, report_id, domain, begin_ts, end_ts, policy, received_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(&a.org)
    .bind(&a.email)
    .bind(&a.report_id)
    .bind(&a.domain)
    .bind(a.begin)
    .bind(a.end)
    .bind(serde_json::to_string(&a.policy)?)
    .bind(now())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else { return Ok(false) };
    for r in &a.records {
        sqlx::query(
            "INSERT INTO dmarc_records
               (report, source_ip, count, disposition, dkim, spf, header_from, auth)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&r.source_ip)
        .bind(r.count)
        .bind(&r.disposition)
        .bind(&r.dkim)
        .bind(&r.spf)
        .bind(&r.header_from)
        .bind(serde_json::to_string(&r.auth)?)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

async fn store_failure(db: &SqlitePool, f: &Failure) -> Result<()> {
    sqlx::query(
        "INSERT INTO dmarc_failures
           (received_at, reporter, domain, source_ip, auth_failure, arrival, mail_from, report, headers)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(now())
    .bind(&f.reporter)
    .bind(&f.domain)
    .bind(&f.source_ip)
    .bind(&f.auth_failure)
    .bind(&f.arrival)
    .bind(&f.mail_from)
    .bind(&f.report)
    .bind(&f.headers)
    .execute(db)
    .await?;
    Ok(())
}

/// Delete reports older than `days`.
pub async fn prune(db: &SqlitePool, days: u32) -> Result<u64> {
    let cutoff = now() - i64::from(days) * 86_400;
    let a = sqlx::query("DELETE FROM dmarc_aggregate WHERE end_ts < ?")
        .bind(cutoff)
        .execute(db)
        .await?
        .rows_affected();
    let f = sqlx::query("DELETE FROM dmarc_failures WHERE received_at < ?")
        .bind(cutoff)
        .execute(db)
        .await?
        .rows_affected();
    Ok(a + f)
}

/// SQL for "aligned DKIM or SPF passed" on a `dmarc_records r` row.
const PASS: &str = "(r.dkim = 'pass' OR r.spf = 'pass')";

fn limit(q: &DmarcQuery) -> i64 {
    q.limit.unwrap_or(50).clamp(1, 500)
}

pub async fn summary(db: &SqlitePool, q: &DmarcQuery) -> Result<DmarcSummary> {
    let days = q.days.unwrap_or(30).clamp(1, 3660);
    let since = now() - days * 86_400;
    let domain = q.domain.as_deref();
    let rows: Vec<(String, i64, i64, i64, i64, i64)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT a.domain, COUNT(DISTINCT a.id),
                COALESCE(SUM(r.count), 0),
                COALESCE(SUM(CASE WHEN {PASS} THEN r.count END), 0),
                COALESCE(SUM(CASE WHEN r.disposition = 'quarantine' THEN r.count END), 0),
                COALESCE(SUM(CASE WHEN r.disposition = 'reject' THEN r.count END), 0)
         FROM dmarc_aggregate a LEFT JOIN dmarc_records r ON r.report = a.id
         WHERE a.end_ts >= ?1 AND (?2 IS NULL OR a.domain = ?2)
         GROUP BY a.domain ORDER BY 3 DESC, 1"
    )))
    .bind(since)
    .bind(domain)
    .fetch_all(db)
    .await?;
    let domains = rows
        .into_iter()
        .map(
            |(domain, reports, messages, pass, quarantined, rejected)| DmarcDomainStats {
                domain,
                reports,
                messages,
                pass,
                fail: messages - pass,
                quarantined,
                rejected,
            },
        )
        .collect();
    let daily: Vec<(i64, i64, i64)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT (a.begin_ts / 86400) * 86400 AS day,
                COALESCE(SUM(CASE WHEN {PASS} THEN r.count END), 0),
                COALESCE(SUM(CASE WHEN NOT {PASS} THEN r.count END), 0)
         FROM dmarc_aggregate a JOIN dmarc_records r ON r.report = a.id
         WHERE a.end_ts >= ?1 AND (?2 IS NULL OR a.domain = ?2)
         GROUP BY day ORDER BY day"
    )))
    .bind(since)
    .bind(domain)
    .fetch_all(db)
    .await?;
    let top: Vec<(String, String, i64)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT r.source_ip, MAX(r.header_from), SUM(r.count) AS n
         FROM dmarc_aggregate a JOIN dmarc_records r ON r.report = a.id
         WHERE a.end_ts >= ?1 AND (?2 IS NULL OR a.domain = ?2) AND NOT {PASS}
         GROUP BY r.source_ip ORDER BY n DESC, 1 LIMIT 10"
    )))
    .bind(since)
    .bind(domain)
    .fetch_all(db)
    .await?;
    let failures: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM dmarc_failures
         WHERE received_at >= ?1 AND (?2 IS NULL OR domain = ?2)",
    )
    .bind(since)
    .bind(domain)
    .fetch_one(db)
    .await?;
    Ok(DmarcSummary {
        days,
        domains,
        daily: daily
            .into_iter()
            .map(|(day, pass, fail)| DmarcDay { day, pass, fail })
            .collect(),
        top_failing: top
            .into_iter()
            .map(|(source_ip, header_from, messages)| DmarcSource {
                source_ip,
                header_from,
                messages,
            })
            .collect(),
        failures,
    })
}

type InfoRow = (i64, String, String, String, i64, i64, i64, i64);

fn info((id, org, report_id, domain, begin, end, messages, pass): InfoRow) -> DmarcReportInfo {
    DmarcReportInfo {
        id,
        org,
        report_id,
        domain,
        begin,
        end,
        messages,
        pass,
        fail: messages - pass,
    }
}

fn info_sql(filter: &str) -> String {
    format!(
        "SELECT a.id, a.org, a.report_id, a.domain, a.begin_ts, a.end_ts,
                COALESCE(SUM(r.count), 0),
                COALESCE(SUM(CASE WHEN {PASS} THEN r.count END), 0)
         FROM dmarc_aggregate a LEFT JOIN dmarc_records r ON r.report = a.id
         WHERE {filter}
         GROUP BY a.id ORDER BY a.id DESC"
    )
}

pub async fn reports(db: &SqlitePool, q: &DmarcQuery) -> Result<Vec<DmarcReportInfo>> {
    let rows: Vec<InfoRow> = sqlx::query_as(AssertSqlSafe(format!(
        "{} LIMIT ?3",
        info_sql("(?1 IS NULL OR a.domain = ?1) AND (?2 IS NULL OR a.id < ?2)")
    )))
    .bind(q.domain.as_deref())
    .bind(q.before)
    .bind(limit(q))
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(info).collect())
}

pub async fn report(db: &SqlitePool, id: i64) -> Result<Option<DmarcReportDetail>> {
    let Some(row) = sqlx::query_as::<_, InfoRow>(AssertSqlSafe(info_sql("a.id = ?1")))
        .bind(id)
        .fetch_optional(db)
        .await?
    else {
        return Ok(None);
    };
    let (email, policy): (String, String) =
        sqlx::query_as("SELECT email, policy FROM dmarc_aggregate WHERE id = ?")
            .bind(id)
            .fetch_one(db)
            .await?;
    let recs: Vec<(String, i64, String, String, String, String, String)> = sqlx::query_as(
        "SELECT source_ip, count, disposition, dkim, spf, header_from, auth
         FROM dmarc_records WHERE report = ? ORDER BY count DESC, rowid",
    )
    .bind(id)
    .fetch_all(db)
    .await?;
    Ok(Some(DmarcReportDetail {
        info: info(row),
        email,
        policy: serde_json::from_str(&policy).unwrap_or_default(),
        records: recs
            .into_iter()
            .map(
                |(source_ip, count, disposition, dkim, spf, header_from, auth)| DmarcRecord {
                    source_ip,
                    count,
                    disposition,
                    dkim,
                    spf,
                    header_from,
                    auth: serde_json::from_str(&auth).unwrap_or_default(),
                },
            )
            .collect(),
    }))
}

type FailureRow = (
    i64,
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);

pub async fn failures(db: &SqlitePool, q: &DmarcQuery) -> Result<Vec<DmarcFailure>> {
    let rows: Vec<FailureRow> = sqlx::query_as(
        "SELECT id, received_at, reporter, domain, source_ip, auth_failure, arrival,
                mail_from, report, headers
         FROM dmarc_failures
         WHERE (?1 IS NULL OR domain = ?1) AND (?2 IS NULL OR id < ?2)
         ORDER BY id DESC LIMIT ?3",
    )
    .bind(q.domain.as_deref())
    .bind(q.before)
    .bind(limit(q))
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                received_at,
                reporter,
                domain,
                source_ip,
                auth_failure,
                arrival,
                mail_from,
                report,
                headers,
            )| {
                DmarcFailure {
                    id,
                    received_at,
                    reporter,
                    domain,
                    source_ip,
                    auth_failure,
                    arrival,
                    mail_from,
                    report,
                    headers,
                }
            },
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const XML: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>1234567890</report_id>
    <date_range><begin>1765929600</begin><end>1766015999</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>Onyx.test</domain><adkim>s</adkim><aspf>s</aspf><p>quarantine</p><sp>quarantine</sp><pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip><count>12</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>onyx.test</header_from></identifiers>
    <auth_results>
      <dkim><domain>onyx.test</domain><result>pass</result><selector>onyx</selector></dkim>
      <spf><domain>onyx.test</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.66</source_ip><count>3</count>
      <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>onyx.test</header_from></identifiers>
    <auth_results><spf><domain>spoofer.example</domain><result>softfail</result></spf></auth_results>
  </record>
</feedback>"#;

    #[test]
    fn aggregate_xml() {
        let a = parse_aggregate(XML.as_bytes()).unwrap();
        assert_eq!(a.org, "google.com");
        assert_eq!(a.report_id, "1234567890");
        assert_eq!(a.domain, "onyx.test");
        assert_eq!((a.begin, a.end), (1765929600, 1766015999));
        assert_eq!(a.policy.p, "quarantine");
        assert_eq!(a.records.len(), 2);
        let r = &a.records[1];
        assert_eq!((r.source_ip.as_str(), r.count), ("203.0.113.66", 3));
        assert_eq!((r.dkim.as_str(), r.spf.as_str()), ("fail", "fail"));
        assert_eq!(r.disposition, "quarantine");
        assert_eq!(r.auth[0].method, "spf");
        assert_eq!(a.records[0].auth[0].selector, "onyx");
    }

    #[test]
    fn dmarcbis_namespace_and_bad_input() {
        let x = XML.replace(
            "<feedback>",
            r#"<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">"#,
        );
        assert_eq!(parse_aggregate(x.as_bytes()).unwrap().records.len(), 2);
        assert!(parse_aggregate(b"<html/>").is_none());
        assert!(parse_aggregate(b"not xml").is_none());
        let dtd = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><feedback/>"#;
        assert!(parse_aggregate(dtd.as_bytes()).is_none());
    }

    fn gzip(b: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    /// A one-member zip archive, deflated.
    pub fn zip(name: &str, b: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        let data = e.finish().unwrap();
        let mut z = Vec::new();
        let common = |z: &mut Vec<u8>| {
            z.extend_from_slice(&20u16.to_le_bytes()); // version needed
            z.extend_from_slice(&0u16.to_le_bytes()); // flags
            z.extend_from_slice(&8u16.to_le_bytes()); // deflate
            z.extend_from_slice(&[0; 4]); // time, date
            z.extend_from_slice(&[0; 4]); // crc (not checked)
            z.extend_from_slice(&(data.len() as u32).to_le_bytes());
            z.extend_from_slice(&(b.len() as u32).to_le_bytes());
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes()); // extra
        };
        z.extend_from_slice(b"PK\x03\x04");
        common(&mut z);
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&data);
        let cd = z.len();
        z.extend_from_slice(b"PK\x01\x02");
        z.extend_from_slice(&20u16.to_le_bytes()); // made by
        common(&mut z);
        z.extend_from_slice(&[0; 10]); // comment len, disk, attrs
        z.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        z.extend_from_slice(name.as_bytes());
        let cd_len = z.len() - cd;
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0; 4]);
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&1u16.to_le_bytes());
        z.extend_from_slice(&(cd_len as u32).to_le_bytes());
        z.extend_from_slice(&(cd as u32).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn compressed() {
        assert_eq!(unpack(&gzip(XML.as_bytes())).unwrap(), XML.as_bytes());
        assert_eq!(
            unpack(&zip("a!b!1!2.xml", XML.as_bytes())).unwrap(),
            XML.as_bytes()
        );
        assert!(unpack(&zip("readme.txt", b"x")).is_none());
        assert!(unpack(b"PK\x03\x04 truncated").is_none());
        // A bomb stops at the limit.
        let big = gzip(&vec![b'a'; MAX_XML as usize + 10]);
        assert!(unpack(&big).is_none());
    }

    fn b64(b: &[u8]) -> String {
        use base64::Engine;
        let s = base64::engine::general_purpose::STANDARD.encode(b);
        s.as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    #[test]
    fn aggregate_mail() {
        let m = format!(
            "From: noreply-dmarc-support@google.com\r\nTo: dmarc@onyx.test\r\n\
             Subject: Report domain: onyx.test\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\n\
             Content-Type: text/plain\r\n\r\nThis is an aggregate report.\r\n--b\r\n\
             Content-Type: application/zip; name=\"google.com!onyx.test!1!2.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
            b64(&zip("google.com!onyx.test!1!2.xml", XML.as_bytes()))
        );
        let r = extract(m.as_bytes());
        assert_eq!(r.aggregates.len(), 1);
        assert!(r.failures.is_empty());
        // A whole body that is the gzip file (Microsoft does this).
        let m = format!(
            "From: dmarcreport@microsoft.com\r\nContent-Type: application/gzip\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            b64(&gzip(XML.as_bytes()))
        );
        assert_eq!(extract(m.as_bytes()).aggregates.len(), 1);
    }

    pub const RUF: &str = "From: dmarc-ruf@reporter.example\r\nTo: dmarc@onyx.test\r\n\
        Subject: DMARC failure report\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/report; report-type=feedback-report; boundary=\"r\"\r\n\r\n\
        --r\r\nContent-Type: text/plain\r\n\r\nA message claiming to be from you failed.\r\n\
        --r\r\nContent-Type: message/feedback-report\r\n\r\n\
        Feedback-Type: auth-failure\r\nUser-Agent: Reporter/1.0\r\nVersion: 1\r\n\
        Original-Mail-From: <bounce@spoofer.example>\r\nArrival-Date: Wed, 16 Dec 2026 10:00:00 +0000\r\n\
        Source-IP: 203.0.113.66\r\nReported-Domain: onyx.test\r\nAuth-Failure: dmarc\r\n\
        Authentication-Results: reporter.example; dmarc=fail header.from=onyx.test\r\n\r\n\
        --r\r\nContent-Type: message/rfc822\r\n\r\n\
        From: CEO <ceo@onyx.test>\r\nTo: victim@reporter.example\r\nSubject: Urgent wire transfer\r\n\r\n\
        Secret body that must not be stored.\r\n--r--\r\n";

    #[test]
    fn failure_report() {
        let r = extract(RUF.as_bytes());
        assert!(r.aggregates.is_empty());
        let f = &r.failures[0];
        assert_eq!(f.reporter, "dmarc-ruf@reporter.example");
        assert_eq!(f.domain, "onyx.test");
        assert_eq!(f.source_ip, "203.0.113.66");
        assert_eq!(f.auth_failure, "dmarc");
        assert_eq!(f.mail_from, "<bounce@spoofer.example>");
        assert!(f.arrival.starts_with("Wed, 16 Dec 2026"));
        assert!(f.headers.contains("Subject: Urgent wire transfer"));
        assert!(!f.headers.contains("Secret body"));
        assert!(f.report.contains("Auth-Failure: dmarc"));

        // Without Reported-Domain, the failing message's From: is used.
        let m = RUF.replace("Reported-Domain: onyx.test\r\n", "");
        assert_eq!(extract(m.as_bytes()).failures[0].domain, "onyx.test");
        // Other feedback types (abuse reports) are not DMARC failures.
        let m = RUF.replace("auth-failure", "abuse");
        assert!(extract(m.as_bytes()).failures.is_empty());
    }
}
