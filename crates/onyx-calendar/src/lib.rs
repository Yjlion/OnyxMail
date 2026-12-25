//! Calendar logic shared by the server, the web client and the bridge. No
//! cryptography and no I/O: see `onyx_crypto::calendar` for how events are
//! protected.

pub mod edit;
pub mod event;
pub mod ical;
pub mod itip;
pub mod recur;
pub mod time;
pub mod view;
mod windows;

pub use jiff::civil;

pub use event::{Attendee, Event, Part, PartStat, Person};
pub use recur::{Occurrence, Rule};
pub use time::{When, Zone};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a valid calendar: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid(what: impl Into<String>) -> Error {
    Error::Invalid(what.into())
}
