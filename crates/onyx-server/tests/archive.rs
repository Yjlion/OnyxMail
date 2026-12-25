//! Export from one server and import into another.

mod common;

use std::cell::{Cell, RefCell};

use onyx_calendar::Event;
use onyx_calendar::event::to_ics;
use onyx_client::archive::{ExportOptions, Format, Importer, Volume, open_backup};
use onyx_client::calendar::CalendarInfo;
use onyx_client::{Contact, Session};
use onyx_proto::*;

fn options(format: Format, password: Option<&str>) -> ExportOptions {
    ExportOptions {
        format,
        folders: None,
        calendars: true,
        contacts: true,
        password: password.map(str::to_string),
        volume_size: 3000,
    }
}

fn go_on(_: u64, _: u64) -> bool {
    true
}

/// (folder, received, flags, message) of everything in the account.
async fn contents(s: &Session) -> Vec<(String, i64, Vec<String>, String)> {
    let mut v = Vec::new();
    for mb in s.mailboxes().await.unwrap() {
        for m in s.list_messages(mb.id, None, 200).await.unwrap().messages {
            let raw = String::from_utf8(s.fetch_raw(m.id).await.unwrap()).unwrap();
            let mut flags = m.flags.clone();
            flags.sort();
            v.push((mb.name.clone(), m.received_at, flags, raw));
        }
    }
    v.sort();
    v
}

async fn export(s: &Session, o: &ExportOptions) -> Vec<Volume> {
    let out = RefCell::new(Vec::new());
    let r = s
        .export(o, &go_on, |v| {
            out.borrow_mut().push(v);
            Ok(())
        })
        .await
        .unwrap();
    assert!(r.failed.is_empty() && !r.cancelled);
    out.into_inner()
}

async fn fill(s: &Session) {
    let work = s.create_mailbox("Work: a/b").await.unwrap();
    let work = work.iter().find(|m| m.name == "Work: a/b").unwrap().id;
    let inbox = common::mailbox(s, role::INBOX).await;
    for i in 0..12i64 {
        let raw = format!(
            "From: Zoë <zoe@ext.test>\r\nTo: x@y.test\r\nSubject: message {i}\r\nMessage-ID: <{i}@ext.test>\r\nStatus: forged\r\n\r\nFrom here\r\n>From there\r\n{}\r\n",
            "text ".repeat(80)
        )
        // Header lines of our own flags never survive an export.
        .replace("Status: forged\r\n", "");
        let mut flags = vec!["label".to_string()];
        if i % 2 == 0 {
            flags.push(flag::SEEN.into());
        }
        if i % 3 == 0 {
            flags.push(flag::FLAGGED.into());
            flags.push(flag::ANSWERED.into());
        }
        let folder = if i < 6 { inbox } else { work };
        s.append(folder, raw.as_bytes(), &flags, Some(1_700_000_000 + i))
            .await
            .unwrap();
    }
    let mut c = Contact::new("Zoë", vec!["zoe@ext.test".into()]);
    c.note = "secret note".into();
    s.save_contact(None, &c).await.unwrap();
    let info = CalendarInfo {
        name: "Home/work".into(),
        color: "#0a7a5c".into(),
    };
    let cal = s.create_calendar(&info).await.unwrap();
    s.import_events(&cal, Event::from_ics(EVENTS).unwrap().0)
        .await
        .unwrap();
}

/// A weekly event with one moved occurrence.
const EVENTS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:a@x\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Europe/Amsterdam:20260302T090000\r\nDTEND;TZID=Europe/Amsterdam:20260302T100000\r\nRRULE:FREQ=WEEKLY;COUNT=5\r\nSUMMARY:Choir\r\nX-KEEP:this\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:a@x\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID;TZID=Europe/Amsterdam:20260309T090000\r\nDTSTART;TZID=Europe/Amsterdam:20260309T110000\r\nDTEND;TZID=Europe/Amsterdam:20260309T120000\r\nSUMMARY:Choir (later)\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

/// Calendars as (name, colour, events).
async fn calendars(s: &Session) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for c in s.calendars().await.unwrap().list {
        let mut e = s.all_events(&c).await.unwrap().list;
        e.sort_by_key(Event::id);
        out.push((c.info.name, c.info.color, to_ics(&e)));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moving_to_another_server() {
    let a = common::start(&[], "").await;
    let b = common::start(&["other.test"], "").await;
    let ann = a.user("ann@onyx.test", false).await;
    fill(&ann).await;
    let before = contents(&ann).await;

    for (format, user) in [
        (Format::Mbox, "ann@other.test"),
        (Format::Eml, "two@other.test"),
    ] {
        let vols = export(&ann, &options(format, Some("backup password"))).await;
        assert!(vols.len() > 1, "{}", vols.len());
        let new = b.user(user, false).await;
        // Twice: the second time everything is there already.
        for round in 0..2 {
            let mut im = Importer::new(&new, None).await.unwrap();
            for v in &vols {
                assert!(v.name.ends_with(".zip.pgp"));
                assert!(!v.data.windows(7).any(|w| w == b"message"));
                assert!(im.add_file(&v.name, &v.data, &go_on).await.is_err());
                assert!(open_backup("wrong", &v.data).is_err());
                let zip = open_backup("backup password", &v.data).unwrap();
                im.add_file(&v.name, &zip, &go_on).await.unwrap();
            }
            im.flush().await.unwrap();
            assert_eq!(im.report.failed, Vec::<String>::new());
            let (added, dup) = if round == 0 { (12, 0) } else { (0, 12) };
            assert_eq!((im.report.messages, im.report.duplicates), (added, dup));
            assert_eq!(im.report.events, if round == 0 { 2 } else { 0 });
        }
        assert_eq!(contents(&new).await, before);
        let cals = calendars(&new).await;
        assert!(cals[0].2.contains("X-KEEP:this"), "{cals:?}");
        assert_eq!(cals, calendars(&ann).await);
        let book = new.contacts().await.unwrap();
        assert_eq!(book.len(), 1);
        assert_eq!(book[0].contact.note, "secret note");
    }
}

/// A message without a date gets two from the clock, which may differ.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_without_a_date() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    let inbox = common::mailbox(&ann, role::INBOX).await;
    let t = 1_700_000_000;
    let plain = "From: cron@ext.test\r\nSubject: backup done\r\n\r\nok\r\n";
    let bad = plain.replace("Subject", "Date: yesterday\r\nSubject");
    let dated = plain.replace(
        "Subject",
        "Date: Tue, 14 Nov 2023 22:13:20 +0000\r\nSubject",
    );
    // Equal messages: two shortly after each other, one minutes later.
    for (raw, at) in [
        (plain, t),
        (plain, t + 2),
        (plain, t + 300),
        (&bad, t + 600),
        (&dated, t + 900),
    ] {
        ann.append(inbox, raw.as_bytes(), &[], Some(at))
            .await
            .unwrap();
    }
    sqlx::query("UPDATE messages SET received_at = received_at - 1")
        .execute(&h.st.db)
        .await
        .unwrap();
    let vols = export(&ann, &options(Format::Mbox, None)).await;
    let import = async |to: &Session| {
        let mut im = Importer::new(to, None).await.unwrap();
        for v in &vols {
            im.add_file(&v.name, &v.data, &go_on).await.unwrap();
        }
        im.flush().await.unwrap();
        (im.report.messages, im.report.duplicates)
    };
    assert_eq!(import(&ann).await, (0, 5));
    assert_eq!(import(&bob).await, (5, 0));
    assert_eq!(import(&bob).await, (0, 5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stops_when_full_and_continues() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    fill(&ann).await;
    let vols = export(&ann, &options(Format::Mbox, None)).await;
    let set = |q: i64| {
        sqlx::query("UPDATE users SET quota_bytes = ? WHERE username = 'bob@onyx.test'")
            .bind(q)
            .execute(&h.st.db)
    };
    // Less than one round of parallel uploads, which may all start before
    // the first of them counts.
    set(4000).await.unwrap();
    let import = async || {
        let mut im = Importer::new(&bob, None).await.unwrap();
        for v in &vols {
            im.add_file(&v.name, &v.data, &go_on).await.unwrap();
        }
        im.flush().await.unwrap();
        im.report
    };
    let first = import().await;
    assert!(first.stopped.is_some(), "{first:?}");
    assert!(first.messages > 0 && first.messages < 12, "{first:?}");
    set(0).await.unwrap();
    let rest = import().await;
    assert!(rest.stopped.is_none());
    assert_eq!(rest.duplicates, first.messages);
    assert_eq!(rest.messages + rest.duplicates, 12);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_and_choose() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    fill(&ann).await;
    let calls = Cell::new(0);
    let r = ann
        .export(
            &options(Format::Mbox, None),
            &|_, _| {
                calls.set(calls.get() + 1);
                calls.get() < 3
            },
            |_| Ok(()),
        )
        .await
        .unwrap();
    assert!(r.cancelled && r.messages < 12);

    let inbox = common::mailbox(&ann, role::INBOX).await;
    let mut o = options(Format::Mbox, None);
    o.folders = Some(vec![inbox]);
    o.volume_size = usize::MAX;
    let vols = export(&ann, &o).await;
    assert_eq!(vols.len(), 1);
    // Everything into one chosen folder.
    let archive = common::mailbox(&ann, role::ARCHIVE).await;
    let mut im = Importer::new(&ann, Some(archive)).await.unwrap();
    im.add_file("x.zip", &vols[0].data, &go_on).await.unwrap();
    im.flush().await.unwrap();
    assert_eq!(common::count(&ann, role::ARCHIVE).await, 6);
}
