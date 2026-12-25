//! Inline SVG icons: simple 24×24 stroke drawings in `currentColor`, so they
//! follow the text colour, the theme and the accent.

use leptos::prelude::*;

/// SVG path data for an icon name. Unknown names draw nothing.
fn paths(name: &str) -> &'static str {
    match name {
        "inbox" => r#"<path d="M3 13h5l2 3h4l2-3h5"/><path d="M5.5 5h13L21 13v6H3v-6z"/>"#,
        "sent" => r#"<path d="M21 3 10 14"/><path d="M21 3l-7 18-4-7-7-4z"/>"#,
        "drafts" | "edit" => r#"<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13 7l4 4"/>"#,
        "trash" | "delete" => {
            r#"<path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/><path d="M10 11v5M14 11v5"/>"#
        }
        "spam" => {
            r#"<path d="M8 3h8l5 5v8l-5 5H8l-5-5V8z"/><path d="M12 8v5"/><path d="M12 16.5v.01"/>"#
        }
        "not-spam" => {
            r#"<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>"#
        }
        "archive" => r#"<path d="M3 4h18v4H3z"/><path d="M5 8v12h14V8"/><path d="M10 12h4"/>"#,
        "folder" => r#"<path d="M3 6h6l2 2h10v11H3z"/>"#,
        "folder-plus" => r#"<path d="M3 6h6l2 2h10v11H3z"/><path d="M12 11v5M9.5 13.5h5"/>"#,
        "move" => {
            r#"<path d="M3 6h6l2 2h10v11H3z"/><path d="M9 13.5h7"/><path d="M13 10.5l3 3-3 3"/>"#
        }
        "copy" => r#"<path d="M8 8h12v12H8z"/><path d="M16 8V4H4v12h4"/>"#,
        "reply" => r#"<path d="M10 7l-5 5 5 5"/><path d="M5 12h9a6 6 0 0 1 6 6"/>"#,
        "reply-all" => {
            r#"<path d="M12 7l-5 5 5 5"/><path d="M7 7l-5 5 5 5"/><path d="M7 12h8a6 6 0 0 1 6 6"/>"#
        }
        "forward" => r#"<path d="M14 7l5 5-5 5"/><path d="M19 12h-9a6 6 0 0 0-6 6"/>"#,
        "star" => {
            r#"<path d="M12 3.5l2.6 5.4 5.9.8-4.3 4.1 1 5.8L12 16.8l-5.2 2.8 1-5.8-4.3-4.1 5.9-.8z"/>"#
        }
        "unread" => r#"<path d="M3 6h18v12H3z"/><path d="M3 6l9 7 9-7"/>"#,
        "read" => r#"<path d="M3 10l9-6 9 6v10H3z"/><path d="M3 10l9 6 9-6"/>"#,
        "download" => r#"<path d="M12 4v11"/><path d="M7 10l5 5 5-5"/><path d="M5 20h14"/>"#,
        "upload" => r#"<path d="M12 16V5"/><path d="M7 10l5-5 5 5"/><path d="M5 20h14"/>"#,
        "source" => r#"<path d="M9 8l-4 4 4 4"/><path d="M15 8l4 4-4 4"/>"#,
        "info" => r#"<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8v.01"/>"#,
        "contacts" => r#"<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>"#,
        "contact-plus" => {
            r#"<circle cx="10" cy="8" r="4"/><path d="M2 21a8 8 0 0 1 16 0"/><path d="M19 8v6M16 11h6"/>"#
        }
        "mask" => {
            r#"<path d="M3 8c3-2 15-2 18 0 0 6-3 9-6 9-1.5 0-2-2-3-2s-1.5 2-3 2c-3 0-6-3-6-9z"/><path d="M7.5 11h2.5M14 11h2.5"/>"#
        }
        "shield" => r#"<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>"#,
        "search" => r#"<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>"#,
        "close" => r#"<path d="M6 6l12 12M18 6L6 18"/>"#,
        "maximize" => r#"<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>"#,
        "restore" => r#"<path d="M8 8V4h12v12h-4"/><path d="M4 8h12v12H4z"/>"#,
        "minimize" => r#"<path d="M5 18h14"/>"#,
        "back" => r#"<path d="M15 6l-6 6 6 6"/>"#,
        "chevron" => r#"<path d="M9 6l6 6-6 6"/>"#,
        "menu" => r#"<path d="M4 6h16M4 12h16M4 18h16"/>"#,
        "more" => r#"<path d="M12 5v.01M12 12v.01M12 19v.01"/>"#,
        "attach" => {
            r#"<path d="M20 11.5l-8.2 8.2a5 5 0 0 1-7.1-7.1l8.5-8.5a3.4 3.4 0 0 1 4.8 4.8l-8.4 8.4a1.7 1.7 0 0 1-2.4-2.4l7.7-7.7"/>"#
        }
        "plus" => r#"<path d="M12 5v14M5 12h14"/>"#,
        "pin" => {
            r#"<path d="M12 21c-4-5-7-8-7-11a7 7 0 0 1 14 0c0 3-3 6-7 11z"/><circle cx="12" cy="10" r="2.5"/>"#
        }
        "bell" => r#"<path d="M6 17V11a6 6 0 0 1 12 0v6l2 2H4z"/><path d="M10 21.5h4"/>"#,
        "calendar" => r#"<path d="M4 6h16v14H4z"/><path d="M4 10h16M8 3v4M16 3v4"/>"#,
        "clock" => r#"<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>"#,
        "check" => r#"<path d="M5 12.5l4.5 4.5L19 7.5"/>"#,
        "refresh" => {
            r#"<path d="M20 11a8 8 0 0 0-14.5-4.5L4 8"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.5 4.5L20 16"/><path d="M20 20v-4h-4"/>"#
        }
        "settings" => {
            r#"<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1 7 17M17 7l2.1-2.1"/>"#
        }
        "lock" => r#"<path d="M5 11h14v10H5z"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>"#,
        "clipboard" => r#"<path d="M8 4h8v3H8z"/><path d="M8 5H5v16h14V5h-3"/>"#,
        "rename" => r#"<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M14 20h6"/>"#,
        "empty" => {
            r#"<path d="M4 7h16"/><path d="M6 7l1 13h10l1-13"/><path d="M9.5 11.5l5 5M14.5 11.5l-5 5"/>"#
        }
        _ => "",
    }
}

/// The icon for a mailbox role (`None` for a custom folder).
pub fn role_icon(role: Option<&str>) -> &'static str {
    match role {
        Some("inbox") => "inbox",
        Some("sent") => "sent",
        Some("drafts") => "drafts",
        Some("trash") => "trash",
        Some("spam") => "spam",
        Some("archive") => "archive",
        _ => "folder",
    }
}

/// An icon, hidden from screen readers: the button or link that holds it
/// carries the accessible name.
#[component]
pub fn Icon(name: &'static str) -> impl IntoView {
    let svg = format!(
        r#"<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" focusable="false">{}</svg>"#,
        paths(name)
    );
    view! { <span class=format!("ic ic-{name}") aria-hidden="true" inner_html=svg></span> }
}

/// A toolbar button showing just an icon, named by `label` for screen
/// readers and as a tooltip.
#[component]
pub fn IconButton(
    name: &'static str,
    label: &'static str,
    #[prop(into, optional)] class: Signal<String>,
    #[prop(into, optional)] disabled: Signal<bool>,
    #[prop(into, optional)] pressed: Option<Signal<bool>>,
    on_click: impl Fn(leptos::ev::MouseEvent) + 'static,
) -> impl IntoView {
    let pressed_attr = move || pressed.map(|p| if p.get() { "true" } else { "false" });
    view! {
        <button
            type="button"
            class=move || format!("icon {}", class.get())
            title=label
            aria-label=label
            aria-pressed=pressed_attr
            disabled=disabled
            on:click=on_click
        >
            <Icon name />
        </button>
    }
}
