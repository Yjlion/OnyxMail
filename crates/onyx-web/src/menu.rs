//! A context menu: opened at the pointer by a right click (or from the
//! keyboard menu key), closed by Escape, a click elsewhere, scrolling or
//! picking an item. Arrow keys move between items; ArrowRight opens a
//! submenu.

use std::rc::Rc;

use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;

use crate::icons::Icon;
use crate::state::Ctx;
use crate::util;

#[derive(Clone)]
pub struct MenuItem {
    pub label: String,
    pub icon: &'static str,
    pub danger: bool,
    pub action: Rc<dyn Fn()>,
    pub sub: Vec<Entry>,
}

impl MenuItem {
    pub fn new(label: impl Into<String>, icon: &'static str, action: impl Fn() + 'static) -> Self {
        Self {
            label: label.into(),
            icon,
            danger: false,
            action: Rc::new(action),
            sub: Vec::new(),
        }
    }

    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    pub fn with_sub(mut self, sub: Vec<Entry>) -> Self {
        self.sub = sub;
        self
    }
}

#[derive(Clone)]
pub enum Entry {
    Item(MenuItem),
    Sep,
}

#[derive(Clone)]
pub struct Menu {
    pub x: i32,
    pub y: i32,
    pub entries: Vec<Entry>,
}

/// Show a menu at viewport position (`x`, `y`).
pub fn open_menu(ctx: Ctx, x: i32, y: i32, entries: Vec<Entry>) {
    ctx.menu.set(Some(Menu { x, y, entries }));
}

/// Install the global listeners that close the menu. Call once.
pub fn install_closers(ctx: Ctx) {
    let w = util::window();
    let close = Closure::<dyn Fn()>::new(move || {
        if ctx.menu.with_untracked(Option::is_some) {
            ctx.menu.set(None);
        }
    });
    for ev in ["click", "resize", "blur"] {
        let _ = w.add_event_listener_with_callback(ev, close.as_ref().unchecked_ref());
    }
    // Scrolling anything but the menu itself closes it.
    let _ =
        w.add_event_listener_with_callback_and_bool("scroll", close.as_ref().unchecked_ref(), true);
    close.forget();
}

/// Focus the next or previous menu item from the one that has focus.
fn step_focus(list: &web_sys::Element, forward: bool) {
    let Ok(items) = list.query_selector_all(":scope > li > button") else {
        return;
    };
    let n = items.length();
    if n == 0 {
        return;
    }
    let active = util::window().document().and_then(|d| d.active_element());
    let mut cur: Option<u32> = None;
    for i in 0..n {
        if let (Some(a), Some(it)) = (&active, items.item(i))
            && a.is_same_node(Some(&it))
        {
            cur = Some(i);
        }
    }
    let next = match (cur, forward) {
        (None, true) => 0,
        (None, false) => n - 1,
        (Some(i), true) => (i + 1) % n,
        (Some(i), false) => (i + n - 1) % n,
    };
    if let Some(el) = items
        .item(next)
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
}

fn on_key(ctx: Ctx, ev: leptos::ev::KeyboardEvent) {
    let Some(target) = ev
        .target()
        .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
    else {
        return;
    };
    // The list the focused item belongs to (the main menu or a submenu).
    let Ok(Some(list)) = target.closest("ul") else {
        return;
    };
    match ev.key().as_str() {
        "Escape" => {
            ev.prevent_default();
            ctx.menu.set(None);
        }
        "ArrowDown" => {
            ev.prevent_default();
            step_focus(&list, true);
        }
        "ArrowUp" => {
            ev.prevent_default();
            step_focus(&list, false);
        }
        "ArrowRight" => {
            // Into the submenu of the focused item.
            if let Ok(Some(li)) = target.closest("li")
                && let Ok(Some(sub)) = li.query_selector(":scope > ul")
            {
                ev.prevent_default();
                let _ = li.class_list().add_1("open");
                step_focus(&sub, true);
            }
        }
        "ArrowLeft" => {
            // Back out of a submenu.
            if list.class_list().contains("sub")
                && let Some(li) = list.parent_element()
            {
                ev.prevent_default();
                let _ = li.class_list().remove_1("open");
                if let Ok(Some(btn)) = li.query_selector(":scope > button")
                    && let Ok(btn) = btn.dyn_into::<web_sys::HtmlElement>()
                {
                    let _ = btn.focus();
                }
            }
        }
        _ => {}
    }
}

fn render_entries(ctx: Ctx, entries: Vec<Entry>, sub: bool) -> impl IntoView {
    view! {
        <ul class="menu-list" class:sub=sub role="menu">
            {entries.into_iter().map(|e| match e {
                Entry::Sep => view! { <li class="sep" role="separator"></li> }.into_any(),
                Entry::Item(it) => {
                    let has_sub = !it.sub.is_empty();
                    let action = it.action.clone();
                    let sub_view = has_sub.then(|| render_entries(ctx, it.sub.clone(), true));
                    view! {
                        <li class:has-sub=has_sub>
                            <button
                                type="button"
                                role="menuitem"
                                class:danger=it.danger
                                aria-haspopup=has_sub.then_some("menu")
                                on:click=move |ev| {
                                    if has_sub {
                                        // Clicking a submenu parent only opens it.
                                        ev.stop_propagation();
                                        if let Some(li) = ev
                                            .current_target()
                                            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
                                            .and_then(|b| b.parent_element())
                                        {
                                            let _ = li.class_list().toggle("open");
                                        }
                                        return;
                                    }
                                    ctx.menu.set(None);
                                    action();
                                }
                            >
                                <Icon name=it.icon />
                                <span class="label">{it.label.clone()}</span>
                                {has_sub.then(|| view! { <span class="more"><Icon name="chevron" /></span> })}
                            </button>
                            {sub_view}
                        </li>
                    }.into_any()
                }
            }).collect_view()}
        </ul>
    }
}

/// The open context menu, if any. Mounted once at the top of the app.
#[component]
pub fn ContextMenu() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let root = NodeRef::<leptos::html::Div>::new();

    // Keep the menu inside the viewport and focus its first item.
    Effect::new(move |_| {
        let open = ctx.menu.with(Option::is_some);
        let Some(el) = root.get() else { return };
        if !open {
            return;
        }
        let w = util::window();
        let vw = w
            .inner_width()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(1024.0);
        let vh = w
            .inner_height()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(768.0);
        let r = el.get_bounding_client_rect();
        let style = web_sys::HtmlElement::style(&el);
        if r.right() > vw - 4.0 {
            let _ = style.set_property("left", &format!("{}px", (vw - r.width() - 4.0).max(4.0)));
        }
        if r.bottom() > vh - 4.0 {
            let _ = style.set_property("top", &format!("{}px", (vh - r.height() - 4.0).max(4.0)));
        }
        if let Ok(Some(list)) = el.query_selector(":scope > ul") {
            step_focus(&list, true);
        }
    });

    move || {
        ctx.menu.get().map(|m| {
            view! {
                <div
                    class="context-menu"
                    node_ref=root
                    style=format!("left:{}px;top:{}px", m.x, m.y)
                    on:click=|ev| ev.stop_propagation()
                    on:contextmenu=|ev| ev.prevent_default()
                    on:keydown=move |ev| on_key(ctx, ev)
                >
                    {render_entries(ctx, m.entries, false)}
                </div>
            }
        })
    }
}

/// Position for a menu opened from the keyboard (Shift+F10 or the menu
/// key) or a "more" button: just below the element.
pub fn anchor_of(ev: &web_sys::Event) -> (i32, i32) {
    ev.current_target()
        .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
        .map(|el| {
            let r = el.get_bounding_client_rect();
            (r.left() as i32 + 8, r.bottom() as i32)
        })
        .unwrap_or((40, 40))
}
