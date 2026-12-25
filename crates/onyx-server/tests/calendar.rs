//! Encrypted calendars and invitations.

mod common;

use common::{Harness, mailbox};
use onyx_calendar::event::{Attendee, PartStat, Person};
use onyx_calendar::itip::{self, Message, Method};
use onyx_calendar::{Event, When};
use onyx_client::Session;
use onyx_client::calendar::{self, Calendar, CalendarInfo};
use onyx_proto::*;

const T: i64 = 1_800_000_000;
const HOME: &str = "Europe/Amsterdam";

fn event(uid: &str, title: &str) -> Event {
    let mut e = Event::new(uid, When::utc(T), When::utc(T + 3600));
    e.title = title.into();
    e.location = "Hidden Valley".into();
    e.stamp = 1000;
    e
}

async fn calendar(s: &Session) -> Calendar {
    let info = CalendarInfo {
        name: "Private things".into(),
        color: "#aa3355".into(),
    };
    s.create_calendar(&info).await.unwrap()
}

/// What the database holds for an event.
async fn raw(h: &Harness, uid: &str) -> (i64, EventData) {
    let prefix = format!("{}%", onyx_calendar::event::uid_prefix(uid));
    let (id, data): (i64, Vec<u8>) =
        sqlx::query_as("SELECT id, data FROM items WHERE kind = 'event' AND tag LIKE ?")
            .bind(prefix)
            .fetch_one(&h.st.db)
            .await
            .unwrap();
    (id, serde_json::from_slice(&data).unwrap())
}

/// Change an event behind the client's back.
async fn tamper(h: &Harness, id: i64, d: &EventData) {
    sqlx::query("UPDATE items SET data = ?, modseq = modseq + 1000 WHERE id = ?")
        .bind(serde_json::to_vec(d).unwrap())
        .bind(id)
        .execute(&h.st.db)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_cannot_read_or_change_events() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let cal = calendar(&ann).await;
    let mut one = event("one", "Doctor Strangename");
    one.attendees = vec![Attendee::new("friend@far.test", "")];
    let two = event("two", "Second");
    ann.change_events(&cal, &[one.clone(), two.clone()], &[])
        .await
        .unwrap();
    let got = ann.calendars().await.unwrap();
    assert_eq!((got.list.len(), got.refused), (1, 0));
    assert_eq!(got.list[0].info.name, "Private things");
    // Without what this client has opened before.
    let fresh = async || ann.calendars().await.unwrap().list.remove(0);
    let v = ann.events(&fresh().await, T, T + 10).await.unwrap();
    assert_eq!(v.list, [one.clone(), two.clone()]);
    assert!(
        ann.events(&cal, T + 200_000, T + 300_000)
            .await
            .unwrap()
            .list
            .is_empty()
    );
    assert_eq!(
        ann.events_by_uid(&cal, "two").await.unwrap(),
        std::slice::from_ref(&two)
    );

    // Nothing readable is stored.
    let all: Vec<Vec<u8>> = sqlx::query_scalar("SELECT data FROM items")
        .fetch_all(&h.st.db)
        .await
        .unwrap();
    for d in &all {
        for word in [
            "Strangename",
            "Hidden",
            "far.test",
            "Private things",
            "aa3355",
        ] {
            assert!(!d.windows(word.len()).any(|w| w == word.as_bytes()));
        }
    }

    // Any change to the stored event is noticed.
    let (id1, d1) = raw(&h, "one").await;
    let (_, d2) = raw(&h, "two").await;
    let mut wrong = Vec::new();
    let mut d = d1.clone();
    d.times.text = d.times.text.replace("DTSTART:2027", "DTSTART:2028");
    assert_ne!(d, d1);
    wrong.push(d); // another time
    let mut d = d1.clone();
    d.details = d2.details.clone();
    wrong.push(d); // the title of another event
    let mut d = d1.clone();
    std::mem::swap(&mut d.details, &mut d.notes);
    wrong.push(d);
    let mut d = d1.clone();
    d.reminders = d1.times.clone();
    wrong.push(d);
    wrong.push(d2);
    for d in wrong {
        tamper(&h, id1, &d).await;
        let v = ann.events(&fresh().await, T, T + 10).await.unwrap();
        assert_eq!((v.list.len(), v.refused), (1, 1));
    }
    // A mix of an old and a new version.
    let mut newer = one.clone();
    newer.title = "Cancelled".into();
    newer.stamp = 2000;
    ann.change_events(&cal, &[newer], &[]).await.unwrap();
    let (_, mut d) = raw(&h, "one").await;
    d.times = d1.times.clone();
    d.reminders = d1.reminders.clone();
    tamper(&h, id1, &d).await;
    assert_eq!(
        ann.events(&fresh().await, T, T + 10).await.unwrap().refused,
        1
    );

    // The key of another user's calendar in place of ours.
    let eve = h.user("eve@onyx.test", false).await;
    calendar(&eve).await;
    let theirs: Vec<u8> = sqlx::query_scalar(
        "SELECT data FROM items WHERE kind = 'calendar' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&h.st.db)
    .await
    .unwrap();
    sqlx::query("UPDATE items SET data = ? WHERE kind = 'calendar' AND tag = ?")
        .bind(theirs)
        .bind(&cal.id)
        .execute(&h.st.db)
        .await
        .unwrap();
    let got = ann.calendars().await.unwrap();
    assert_eq!((got.list.len(), got.refused), (0, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_checks_what_it_stores() {
    let h = common::start(&[], "[limits]\nmax_events = 2\n").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    let cal = calendar(&ann).await;
    let two = [event("1", ""), event("2", "")];
    ann.change_events(&cal, &two, &[]).await.unwrap();
    // The limit, and all or nothing.
    let more = [event("1", "changed"), event("3", "")];
    assert!(ann.change_events(&cal, &more, &[]).await.is_err());
    assert_eq!(ann.all_events(&cal).await.unwrap().list, two);
    // Wrong id, wrong signature, somebody else's calendar.
    let (_, good) = raw(&h, "1").await;
    let url = format!("{}/api/v1/calendars/{}/events", h.base, cal.id);
    let put = async |s: &Session, id: String, data: EventData| {
        let req = EventsRequest {
            put: vec![EventPut { id, data }],
            delete: vec![],
        };
        reqwest::Client::new()
            .post(&url)
            .bearer_auth(s.client.token().unwrap())
            .json(&req)
            .send()
            .await
            .unwrap()
            .error_for_status()
    };
    let id = event("1", "").id();
    put(&ann, id.clone(), good.clone()).await.unwrap();
    assert!(put(&ann, event("2", "").id(), good.clone()).await.is_err());
    assert!(put(&bob, id.clone(), good.clone()).await.is_err());
    let mut bad = good.clone();
    bad.times.text.push(' ');
    assert!(put(&ann, id.clone(), bad).await.is_err());
    let mut bad = good.clone();
    bad.details.data = B64(b"readable".to_vec());
    assert!(put(&ann, id, bad).await.is_err());
    assert!(bob.all_events(&cal).await.unwrap().list.is_empty());

    // Changes since a moment, and deleting.
    let (_, seq) = ann.event_changes(&cal, 0).await.unwrap();
    ann.change_events(&cal, &[], &two[..1]).await.unwrap();
    let (c, _) = ann.event_changes(&cal, seq).await.unwrap();
    assert_eq!(c, [(two[0].id(), None)]);
    ann.delete_calendar(&cal.id).await.unwrap();
    assert!(ann.calendars().await.unwrap().list.is_empty());
    assert!(ann.change_events(&cal, &two, &[]).await.is_err());
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items WHERE length(data) > 0")
        .fetch_one(&h.st.db)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// The newest invitation in the inbox and its verified sender.
async fn invitation(s: &Session) -> (Message, Option<String>) {
    let mb = mailbox(s, role::INBOX).await;
    let m = s
        .list_messages(mb, None, 10)
        .await
        .unwrap()
        .messages
        .remove(0);
    let raw = s.fetch_raw(m.id).await.unwrap();
    let auth = s.decrypt_summary(&m).unwrap().auth_results;
    let sender = s.verified_sender(&m, auth.as_deref(), &raw).await.unwrap();
    (calendar::invitation(&raw).unwrap(), sender)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invitations() {
    let h = common::start(&[], "").await;
    let ann = h.user("ann@onyx.test", false).await;
    let bob = h.user("bob@onyx.test", false).await;
    let eve = h.user("eve@onyx.test", false).await;
    let (cal_a, cal_b) = (calendar(&ann).await, calendar(&bob).await);
    let mut e = event("party", "Party");
    e.organizer = Some(Person {
        email: "ann@onyx.test".into(),
        name: "Ann".into(),
    });
    e.attendees = vec![Attendee::new("bob@onyx.test", "Bob")];
    ann.change_events(&cal_a, &[e.clone()], &[]).await.unwrap();
    let to_bob = ["bob@onyx.test".to_string()];
    let to_ann = ["ann@onyx.test".to_string()];
    let send = async |s: &Session, from: &str, to: &[String], m: &Message| {
        s.send_itip(("X", from), to, "Invitation", "text", m).await
    };
    let events = async |s: &Session, c: &Calendar| s.events_by_uid(c, "party").await.unwrap();

    send(&ann, "ann@onyx.test", &to_bob, &itip::request(&[e.clone()]))
        .await
        .unwrap();
    let (m, sender) = invitation(&bob).await;
    assert_eq!(sender.as_deref(), Some("ann@onyx.test"));
    assert_eq!(
        (m.method, m.event().title.as_str()),
        (Method::Request, "Party")
    );
    // Nothing is added by itself.
    assert!(
        bob.apply_itip(&m, sender.as_deref())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(events(&bob, &cal_b).await.is_empty());
    let mine = bob
        .accept_invitation(
            &cal_b,
            &m,
            sender.as_deref(),
            PartStat::Accepted,
            HOME,
            &[5],
        )
        .await
        .unwrap();
    assert_eq!(mine[0].reminders, [5]);
    let r = itip::reply(&mine, "bob@onyx.test", PartStat::Accepted, 2000);

    // Eve answers in Bob's name.
    send(&eve, "eve@onyx.test", &to_ann, &r).await.unwrap();
    let (m, sender) = invitation(&ann).await;
    assert_eq!(sender.as_deref(), Some("eve@onyx.test"));
    assert!(
        ann.apply_itip(&m, sender.as_deref())
            .await
            .unwrap()
            .is_empty()
    );
    // Bob's own answer.
    send(&bob, "bob@onyx.test", &to_ann, &r).await.unwrap();
    let (m, sender) = invitation(&ann).await;
    assert_eq!(
        ann.apply_itip(&m, sender.as_deref()).await.unwrap().len(),
        1
    );
    let at_ann = events(&ann, &cal_a).await;
    assert_eq!(at_ann[0].attendees[0].status, PartStat::Accepted);

    // From outside without a valid DMARC result: not trusted.
    let raw = format!(
        "From: ann@onyx.test\r\nTo: bob@onyx.test\r\nMIME-Version: 1.0\r\nContent-Type: text/calendar; method=CANCEL\r\n\r\n{}",
        itip::cancel(&e, 3000).to_ics()
    );
    h.lmtp("mallory@far.test", &["bob@onyx.test"], &raw).await;
    let (m, sender) = invitation(&bob).await;
    assert_eq!((m.method, sender.as_deref()), (Method::Cancel, None));
    assert!(
        bob.apply_itip(&m, sender.as_deref())
            .await
            .unwrap()
            .is_empty()
    );
    // Eve cancels, then Ann.
    send(&eve, "eve@onyx.test", &to_bob, &itip::cancel(&e, 3000))
        .await
        .unwrap();
    let (m, sender) = invitation(&bob).await;
    assert!(
        bob.apply_itip(&m, sender.as_deref())
            .await
            .unwrap()
            .is_empty()
    );
    send(&ann, "ann@onyx.test", &to_bob, &itip::cancel(&e, 3000))
        .await
        .unwrap();
    let (m, sender) = invitation(&bob).await;
    assert_eq!(
        bob.apply_itip(&m, sender.as_deref()).await.unwrap().len(),
        1
    );
    let now = events(&bob, &cal_b).await;
    assert!(now[0].cancelled && now[0].reminders.is_empty());
}
