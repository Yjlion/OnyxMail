//! Filter rules: the editor (a Settings card) and the runner. Rules on the
//! envelope run on the server; rules on headers run here, on new Inbox
//! mail, whenever the client syncs.

use std::cell::Cell;

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::filter::{self, RunsOn};
use onyx_proto::{Action, Condition, Rule};

use crate::i18n::{t, tf};
use crate::state::{Ctx, session, sorted_mailboxes};
use crate::util;

/// An edit to the rule list.
type Change = Box<dyn FnOnce(&mut Vec<Rule>)>;

thread_local! {
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    static AGAIN: Cell<bool> = const { Cell::new(false) };
}

/// Run the header rules on new Inbox mail (one run at a time).
pub fn run_soon(ctx: Ctx) {
    if RUNNING.with(|r| r.replace(true)) {
        AGAIN.with(|a| a.set(true));
        return;
    }
    spawn_local(async move {
        loop {
            AGAIN.with(|a| a.set(false));
            let Some(s) = session() else { break };
            match s.apply_client_rules(None).await {
                Ok(0) => {}
                Ok(_) => ctx.refresh_soon(),
                Err(e) => web_sys::console::warn_1(&format!("filter rules: {e}").into()),
            }
            if !AGAIN.with(Cell::get) {
                break;
            }
        }
        RUNNING.with(|r| r.set(false));
    });
}

fn field_label(f: &str) -> &'static str {
    match f {
        filter::SENDER => t("filters.f.sender"),
        filter::RECIPIENT => t("filters.f.recipient"),
        filter::TAG => t("filters.f.tag"),
        filter::FROM => t("filters.f.from"),
        filter::TO_CC => t("filters.f.to_cc"),
        filter::SUBJECT => t("filters.f.subject"),
        filter::LIST_ID => t("filters.f.list_id"),
        _ => t("filters.f.has_attachment"),
    }
}

fn op_label(o: &str) -> &'static str {
    match o {
        "is" => t("filters.op.is"),
        "starts_with" => t("filters.op.starts_with"),
        "ends_with" => t("filters.op.ends_with"),
        "not_contains" => t("filters.op.not_contains"),
        _ => t("filters.op.contains"),
    }
}

fn describe(r: &Rule) -> String {
    let conds: Vec<String> = r
        .conditions
        .iter()
        .map(|c| {
            format!(
                "{} {} \u{201c}{}\u{201d}",
                field_label(&c.field),
                op_label(&c.op),
                c.value
            )
        })
        .collect();
    let joiner = if r.match_all {
        t("filters.and")
    } else {
        t("filters.or")
    };
    let acts: Vec<String> = r
        .actions
        .iter()
        .map(|a| match a {
            Action::Move { folder } => tf("filters.a.move_to", &[("folder", folder)]),
            Action::MarkRead => t("filters.a.mark_read").to_string(),
            Action::Flag => t("filters.a.flag").to_string(),
            Action::Label { label } => tf("filters.a.label_as", &[("label", label)]),
            Action::Trash => t("filters.a.trash").to_string(),
        })
        .collect();
    format!(
        "{} \u{2192} {}",
        conds.join(&format!(" {joiner} ")),
        acts.join(", ")
    )
}

fn new_rule() -> Rule {
    Rule {
        id: format!("{:016x}", (js_sys::Math::random() * 1e16) as u64),
        name: String::new(),
        enabled: true,
        match_all: true,
        conditions: vec![Condition {
            field: filter::FROM.into(),
            op: "contains".into(),
            value: String::new(),
        }],
        actions: vec![Action::MarkRead],
        stop: false,
    }
}

fn action_kind(a: &Action) -> &'static str {
    match a {
        Action::Move { .. } => "move",
        Action::MarkRead => "mark_read",
        Action::Flag => "flag",
        Action::Label { .. } => "label",
        Action::Trash => "trash",
    }
}

#[component]
pub fn FiltersCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    // Server rules first: they run first, on delivery.
    let rules = RwSignal::new(None::<Vec<Rule>>);
    let editing = RwSignal::new(None::<(Option<usize>, Rule)>);
    let busy = RwSignal::new(false);
    if let Some(s) = session() {
        spawn_local(async move {
            match s.rules().await {
                Ok((mut server, client)) => {
                    server.extend(client.rules);
                    rules.set(Some(server));
                }
                Err(e) => ctx.api_error(e),
            }
        });
    }
    let save_all = move |list: Vec<Rule>| {
        let Some(s) = session() else { return };
        busy.set(true);
        spawn_local(async move {
            match s.save_rules(&list).await {
                Ok(()) => {
                    let mut sorted: Vec<Rule> = list
                        .iter()
                        .filter(|r| r.runs_on() == RunsOn::Server)
                        .cloned()
                        .collect();
                    sorted.extend(
                        list.iter()
                            .filter(|r| r.runs_on() == RunsOn::Client)
                            .cloned(),
                    );
                    rules.set(Some(sorted));
                    editing.set(None);
                    ctx.info(t("filters.saved"));
                    run_soon(ctx);
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };
    let change = move |f: Change| {
        let mut list = rules.get_untracked().unwrap_or_default();
        f(&mut list);
        save_all(list);
    };
    let apply_now = move |_| {
        if !util::confirm(t("filters.apply_confirm")) {
            return;
        }
        let Some(s) = session() else { return };
        busy.set(true);
        spawn_local(async move {
            match s.apply_client_rules(Some(0)).await {
                Ok(n) => {
                    ctx.info(tf("filters.applied", &[("n", &n.to_string())]));
                    ctx.refresh_soon();
                }
                Err(e) => ctx.api_error(e),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="card filters">
            <h3>{t("filters.title")}</h3>
            <p class="muted small">{t("filters.hint")}</p>
            {move || match rules.get() {
                None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                Some(list) if list.is_empty() => view! { <p class="empty-note">{t("filters.none")}</p> }.into_any(),
                Some(list) => {
                    let n = list.len();
                    view! {
                        <ul class="rule-list">
                            {list.into_iter().enumerate().map(|(i, r)| {
                                let on_server = r.runs_on() == RunsOn::Server;
                                let (r1, r2) = (r.clone(), r.clone());
                                let enabled = r.enabled;
                                view! {
                                    <li class="rule" class:disabled=!enabled>
                                        <div class="rule-main">
                                            <div class="hrow">
                                                <strong dir="auto">{if r.name.is_empty() { t("filters.unnamed").to_string() } else { r.name.clone() }}</strong>
                                                <span class="badge" title=if on_server { t("filters.server_hint") } else { t("filters.client_hint") }>
                                                    {if on_server { t("filters.on_server") } else { t("filters.in_browser") }}
                                                </span>
                                                {r.stop.then(|| view! { <span class="muted small">{t("filters.stops")}</span> })}
                                            </div>
                                            <div class="muted small" dir="auto">{describe(&r)}</div>
                                        </div>
                                        <div class="actions">
                                            <label class="check small" title=t("filters.enabled")>
                                                <input type="checkbox" prop:checked=enabled on:change=move |_| change(Box::new(move |l| if let Some(x) = l.get_mut(i) { x.enabled = !x.enabled }))/>
                                            </label>
                                            <button class="small" disabled=move || i == 0 || busy.get() title=t("filters.up") aria-label=t("filters.up") on:click=move |_| change(Box::new(move |l| l.swap(i, i - 1)))>"↑"</button>
                                            <button class="small" disabled=move || i + 1 == n || busy.get() title=t("filters.down") aria-label=t("filters.down") on:click=move |_| change(Box::new(move |l| l.swap(i, i + 1)))>"↓"</button>
                                            <button class="small" on:click=move |_| editing.set(Some((Some(i), r1.clone())))>{t("filters.edit")}</button>
                                            <button class="small danger" on:click=move |_| {
                                                if util::confirm(&tf("filters.delete_confirm", &[("name", &r2.name)])) {
                                                    change(Box::new(move |l| { l.remove(i); }));
                                                }
                                            }>{t("filters.delete")}</button>
                                        </div>
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    }.into_any()
                }
            }}
            {move || match editing.get() {
                Some((idx, r)) => view! {
                    <RuleEditor
                        rule=r
                        busy
                        on_save=Callback::new(move |r: Rule| {
                            let mut list = rules.get_untracked().unwrap_or_default();
                            match idx {
                                Some(i) if i < list.len() => list[i] = r,
                                _ => list.push(r),
                            }
                            save_all(list);
                        })
                        on_cancel=Callback::new(move |()| editing.set(None))
                    />
                }.into_any(),
                None => view! {
                    <div class="hrow">
                        <button class="primary" on:click=move |_| editing.set(Some((None, new_rule())))>{t("filters.add")}</button>
                        <button disabled=busy on:click=apply_now>{t("filters.apply_now")}</button>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}

#[component]
fn RuleEditor(
    rule: Rule,
    busy: RwSignal<bool>,
    on_save: Callback<Rule>,
    on_cancel: Callback<()>,
) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let r = RwSignal::new(rule);
    let folders = move || {
        sorted_mailboxes(ctx.mailboxes.get())
            .into_iter()
            .filter(|m| m.role.as_deref() != Some(onyx_proto::role::DRAFTS))
            .map(|m| m.name)
            .collect::<Vec<_>>()
    };
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let rule = r.get_untracked();
        if let Err(e) = rule.validate() {
            ctx.error(e);
            return;
        }
        on_save.run(rule);
    };
    let fields = filter::FIELDS;
    let ops = filter::OPS;
    view! {
        <form class="rule-editor" on:submit=save>
            <label class="field">{t("filters.name")}
                <input type="text" dir="auto" maxlength="100" prop:value=move || r.with(|r| r.name.clone())
                    on:input=move |ev| r.update(|r| r.name = event_target_value(&ev)) />
            </label>
            <div class="hrow">
                <span>{t("filters.when")}</span>
                <select on:change=move |ev| { let all = event_target_value(&ev) == "all"; r.update(|r| r.match_all = all) }>
                    <option value="all" selected=move || r.with(|r| r.match_all)>{t("filters.all")}</option>
                    <option value="any" selected=move || r.with(|r| !r.match_all)>{t("filters.any")}</option>
                </select>
            </div>
            {move || {
                let conds = r.with(|r| r.conditions.clone());
                let many = conds.len() > 1;
                conds.into_iter().enumerate().map(|(i, c)| {
                    let (cf, co) = (c.field.clone(), c.op.clone());
                    view! {
                        <div class="hrow cond">
                            <select aria-label=t("filters.field") on:change=move |ev| { let v = event_target_value(&ev); r.update(|r| r.conditions[i].field = v) }>
                                {fields.iter().map(|f| view! { <option value=*f selected=*f == cf>{field_label(f)}</option> }).collect_view()}
                            </select>
                            {if cf == filter::HAS_ATTACHMENT {
                                view! {
                                    <select aria-label=t("filters.value") on:change=move |ev| { let v = event_target_value(&ev); r.update(|r| { r.conditions[i].op = "is".into(); r.conditions[i].value = v; }) }>
                                        <option value="" selected=c.value.is_empty()>"—"</option>
                                        <option value="yes" selected=c.value == "yes">{t("filters.yes")}</option>
                                        <option value="no" selected=c.value == "no">{t("filters.no")}</option>
                                    </select>
                                }.into_any()
                            } else {
                                view! {
                                    <select aria-label=t("filters.op") on:change=move |ev| { let v = event_target_value(&ev); r.update(|r| r.conditions[i].op = v) }>
                                        {ops.iter().map(|o| view! { <option value=*o selected=*o == co>{op_label(o)}</option> }).collect_view()}
                                    </select>
                                    <input type="text" dir="auto" aria-label=t("filters.value") prop:value=c.value.clone()
                                        on:input=move |ev| { let v = event_target_value(&ev); r.update(|r| r.conditions[i].value = v) } />
                                }.into_any()
                            }}
                            {many.then(|| view! { <button type="button" class="small" aria-label=t("filters.remove") title=t("filters.remove") on:click=move |_| r.update(|r| { r.conditions.remove(i); })>"×"</button> })}
                        </div>
                    }
                }).collect_view()
            }}
            <div><button type="button" class="link small" on:click=move |_| r.update(|r| r.conditions.push(Condition { field: filter::SUBJECT.into(), op: "contains".into(), value: String::new() }))>{t("filters.add_condition")}</button></div>
            <div class="hrow"><span>{t("filters.then")}</span></div>
            {move || {
                let acts = r.with(|r| r.actions.clone());
                let many = acts.len() > 1;
                acts.into_iter().enumerate().map(|(i, a)| {
                    let kind = action_kind(&a);
                    let extra = match &a {
                        Action::Move { folder } => {
                            let cur = folder.clone();
                            view! {
                                <select aria-label=t("filters.folder") on:change=move |ev| { let v = event_target_value(&ev); r.update(|r| r.actions[i] = Action::Move { folder: v }) }>
                                    <option value="" selected=cur.is_empty()>"—"</option>
                                    {folders().into_iter().map(|f| { let sel = f == cur; view! { <option value=f.clone() selected=sel>{f.clone()}</option> } }).collect_view()}
                                </select>
                            }.into_any()
                        }
                        Action::Label { label } => view! {
                            <input type="text" aria-label=t("filters.label") placeholder=t("filters.label_hint") prop:value=label.clone()
                                on:input=move |ev| { let v = event_target_value(&ev).trim().replace(' ', "-"); r.update(|r| r.actions[i] = Action::Label { label: v }) } />
                        }.into_any(),
                        _ => ().into_any(),
                    };
                    view! {
                        <div class="hrow cond">
                            <select aria-label=t("filters.action") on:change=move |ev| {
                                let a = match event_target_value(&ev).as_str() {
                                    "move" => Action::Move { folder: String::new() },
                                    "flag" => Action::Flag,
                                    "label" => Action::Label { label: String::new() },
                                    "trash" => Action::Trash,
                                    _ => Action::MarkRead,
                                };
                                r.update(|r| r.actions[i] = a);
                            }>
                                {[("move", t("filters.a.move")), ("mark_read", t("filters.a.mark_read")), ("flag", t("filters.a.flag")), ("label", t("filters.a.label")), ("trash", t("filters.a.trash"))]
                                    .into_iter().map(|(k, l)| view! { <option value=k selected=k == kind>{l}</option> }).collect_view()}
                            </select>
                            {extra}
                            {many.then(|| view! { <button type="button" class="small" aria-label=t("filters.remove") title=t("filters.remove") on:click=move |_| r.update(|r| { r.actions.remove(i); })>"×"</button> })}
                        </div>
                    }
                }).collect_view()
            }}
            <div><button type="button" class="link small" on:click=move |_| r.update(|r| r.actions.push(Action::Flag))>{t("filters.add_action")}</button></div>
            <label class="check"><input type="checkbox" prop:checked=move || r.with(|r| r.stop) on:change=move |ev| { let on = event_target_checked(&ev); r.update(|r| r.stop = on) } /> {t("filters.stop")}</label>
            <p class="muted small">
                {move || if r.with(|r| r.runs_on()) == RunsOn::Server { t("filters.server_hint") } else { t("filters.client_hint") }}
            </p>
            <div class="hrow">
                <button type="submit" class="primary" disabled=busy>{t("filters.save")}</button>
                <button type="button" on:click=move |_| on_cancel.run(())>{t("app.cancel")}</button>
            </div>
        </form>
    }
}
