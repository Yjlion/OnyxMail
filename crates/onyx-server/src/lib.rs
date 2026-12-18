//! OnyxMail server library (used by the `onyx-server` binary and tests).

pub mod acme;
pub mod admin;
pub mod api;
pub mod auth;
pub mod blobs;
pub mod config;
pub mod contacts;
pub mod db;
pub mod delivery;
pub mod dkim;
pub mod dmarc_reports;
pub mod error;
pub mod events;
pub mod masked;
pub mod metrics;
pub mod ownership;
pub mod ratelimit;
pub mod replication;
pub mod server;
pub mod smtp;
pub mod state;
pub mod store;
pub mod tls;
pub mod totp;
pub mod util;
pub mod web;
