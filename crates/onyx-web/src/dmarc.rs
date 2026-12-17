//! Admin portal, DMARC tab: what other mail providers report about mail
//! using our domains (aggregate RUA and failure RUF reports).

use leptos::prelude::*;
use leptos::task::spawn_local;
use onyx_proto::{
    DmarcDay, DmarcFailure, DmarcQuery, DmarcReportDetail, DmarcReportInfo, DmarcSummary,
};

use crate::i18n::{t, tf};
use crate::state::{Ctx, session};
use crate::util;

const DAY: i64 = 86_400;

fn num(n: i64) -> String {
    js_sys::Number::from(n as f64)
        .to_locale_string("default")
        .into()
}

fn pct(part: i64, whole: i64) -> String {
    if whole == 0 {
        "–".into()
    } else {
        format!("{:.1}%", part as f64 * 100.0 / whole as f64)
    }
}

fn result_class(r: &str) -> &'static str {
    match r {
        "pass" => "result-pass",
        "fail" => "result-fail",
        _ => "",
    }
}

#[component]
pub fn DmarcTab() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let days = RwSignal::new(30i64);
    let domain = RwSignal::new(None::<String>);
    let known = RwSignal::new(Vec::<String>::new());
    let summary = RwSignal::new(None::<DmarcSummary>);
    let reports = RwSignal::new(None::<Vec<DmarcReportInfo>>);
    let failures = RwSignal::new(None::<Vec<DmarcFailure>>);
    let open = RwSignal::new(None::<DmarcReportDetail>);
    let reload = move || {
        let Some(s) = session() else { return };
        let q = DmarcQuery {
            domain: domain.get_untracked(),
            days: Some(days.get_untracked()),
            before: None,
            limit: Some(100),
        };
        spawn_local(async move {
            match s.admin_dmarc_summary(&q).await {
                Ok(x) => {
                    if q.domain.is_none() {
                        known.set(x.domains.iter().map(|d| d.domain.clone()).collect());
                    }
                    summary.set(Some(x));
                }
                Err(e) => return ctx.api_error(e),
            }
            let lq = DmarcQuery { days: None, ..q };
            match s.admin_dmarc_reports(&lq).await {
                Ok(x) => reports.set(Some(x)),
                Err(e) => ctx.api_error(e),
            }
            match s.admin_dmarc_failures(&lq).await {
                Ok(x) => failures.set(Some(x)),
                Err(e) => ctx.api_error(e),
            }
        });
    };
    reload();
    let open_report = move |id: i64| {
        let Some(s) = session() else { return };
        spawn_local(async move {
            match s.admin_dmarc_report(id).await {
                Ok(d) => open.set(Some(d)),
                Err(e) => ctx.api_error(e),
            }
        });
    };

    view! {
        <div class="dmarc">
            <div class="card">
                <div class="hrow spread">
                    <h3>{t("admin.tab.dmarc")}</h3>
                    <div class="hrow">
                        <select
                            aria-label=t("dmarc.col.domain")
                            on:change=move |ev| {
                                let v = event_target_value(&ev);
                                domain.set((!v.is_empty()).then_some(v));
                                open.set(None);
                                reload();
                            }
                        >
                            <option value="">{t("dmarc.all_domains")}</option>
                            {move || known.get().into_iter().map(|d| {
                                let sel = domain.get_untracked().as_deref() == Some(d.as_str());
                                view! { <option value=d.clone() selected=sel>{d.clone()}</option> }
                            }).collect_view()}
                        </select>
                        <select
                            aria-label=t("dmarc.col.period")
                            on:change=move |ev| {
                                if let Ok(n) = event_target_value(&ev).parse() {
                                    days.set(n);
                                    reload();
                                }
                            }
                        >
                            {[7i64, 30, 90, 365].into_iter().map(|n| view! {
                                <option value=n.to_string() selected=n == 30>
                                    {tf("dmarc.days", &[("n", &n.to_string())])}
                                </option>
                            }).collect_view()}
                        </select>
                        <button class="small" on:click=move |_| reload()>{t("admin.refresh")}</button>
                    </div>
                </div>
                <p class="muted small">{t("dmarc.hint")}</p>
                {move || match summary.get() {
                    None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                    Some(s) if s.domains.is_empty() => view! { <p class="empty-note">{t("dmarc.empty")}</p> }.into_any(),
                    Some(s) => view! { <DomainTable s=s /> }.into_any(),
                }}
            </div>
            {move || summary.get().filter(|s| !s.daily.is_empty()).map(|s| view! {
                <div class="card">
                    <h3>{t("dmarc.daily")}</h3>
                    <DailyChart daily=s.daily.clone() days=s.days />
                </div>
            })}
            {move || summary.get().filter(|s| !s.top_failing.is_empty()).map(|s| view! {
                <div class="card">
                    <h3>{t("dmarc.top_failing")}</h3>
                    <p class="muted small">{t("dmarc.top_failing_hint")}</p>
                    <div class="table-wrap">
                    <table class="table">
                        <thead><tr>
                            <th>{t("dmarc.col.source")}</th>
                            <th>{t("dmarc.col.header_from")}</th>
                            <th class="num">{t("dmarc.col.messages")}</th>
                        </tr></thead>
                        <tbody>
                            {s.top_failing.into_iter().map(|x| view! {
                                <tr>
                                    <td class="mono">{x.source_ip}</td>
                                    <td>{x.header_from}</td>
                                    <td class="num">{num(x.messages)}</td>
                                </tr>
                            }).collect_view()}
                        </tbody>
                    </table>
                    </div>
                </div>
            })}
            <div class="card">
                {move || match open.get() {
                    Some(d) => view! { <ReportDetail d=d on_back=move || open.set(None) /> }.into_any(),
                    None => view! {
                        <h3>{t("dmarc.reports")}</h3>
                        {move || match reports.get() {
                            None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                            Some(r) if r.is_empty() => view! { <p class="empty-note">{t("dmarc.empty")}</p> }.into_any(),
                            Some(r) => view! {
                                <div class="table-wrap">
                                <table class="table">
                                    <thead><tr>
                                        <th>{t("dmarc.col.org")}</th>
                                        <th>{t("dmarc.col.domain")}</th>
                                        <th>{t("dmarc.col.period")}</th>
                                        <th class="num">{t("dmarc.col.messages")}</th>
                                        <th class="num">{t("dmarc.col.fail")}</th>
                                    </tr></thead>
                                    <tbody>
                                        {r.into_iter().map(|x| {
                                            let id = x.id;
                                            view! {
                                                <tr class="clickable" tabindex="0"
                                                    on:click=move |_| open_report(id)
                                                    on:keydown=move |ev| if ev.key() == "Enter" { open_report(id) }>
                                                    <td>{x.org}</td>
                                                    <td>{x.domain}</td>
                                                    <td>{format!("{} – {}", util::utc_day(x.begin), util::utc_day(x.end))}</td>
                                                    <td class="num">{num(x.messages)}</td>
                                                    <td class="num">{num(x.fail)}</td>
                                                </tr>
                                            }
                                        }).collect_view()}
                                    </tbody>
                                </table>
                                </div>
                            }.into_any(),
                        }}
                    }.into_any(),
                }}
            </div>
            <div class="card">
                <h3>{t("dmarc.failures")}</h3>
                {move || match failures.get() {
                    None => view! { <p class="muted">{t("app.loading_short")}</p> }.into_any(),
                    Some(f) if f.is_empty() => view! { <p class="empty-note">{t("dmarc.no_failures")}</p> }.into_any(),
                    Some(f) => view! { <FailureList f=f /> }.into_any(),
                }}
            </div>
        </div>
    }
}

#[component]
fn DomainTable(s: DmarcSummary) -> impl IntoView {
    view! {
        <div class="table-wrap">
        <table class="table">
            <thead><tr>
                <th>{t("dmarc.col.domain")}</th>
                <th class="num">{t("dmarc.col.reports")}</th>
                <th class="num">{t("dmarc.col.messages")}</th>
                <th class="num">{t("dmarc.col.pass")}</th>
                <th class="num">{t("dmarc.col.fail")}</th>
                <th class="num">{t("dmarc.col.quarantined")}</th>
                <th class="num">{t("dmarc.col.rejected")}</th>
            </tr></thead>
            <tbody>
                {s.domains.into_iter().map(|d| view! {
                    <tr>
                        <td>{d.domain}</td>
                        <td class="num">{num(d.reports)}</td>
                        <td class="num">{num(d.messages)}</td>
                        <td class="num">{format!("{} ({})", num(d.pass), pct(d.pass, d.messages))}</td>
                        <td class="num">{num(d.fail)}</td>
                        <td class="num">{num(d.quarantined)}</td>
                        <td class="num">{num(d.rejected)}</td>
                    </tr>
                }).collect_view()}
            </tbody>
        </table>
        </div>
        {(s.failures > 0).then(|| view! {
            <p class="small">{tf("dmarc.failure_count", &[("n", &num(s.failures))])}</p>
        })}
    }
}

/// Round up to 1, 2 or 5 × 10^k.
fn nice_max(v: i64) -> i64 {
    let mut step = 1;
    loop {
        for m in [1, 2, 5] {
            if m * step >= v {
                return (m * step).max(1);
            }
        }
        step *= 10;
    }
}

/// A bar segment whose top corners are rounded (the data end) and whose
/// base is square.
fn bar_path(x: f64, y: f64, w: f64, h: f64, round: bool) -> String {
    let r = if round { 4f64.min(h).min(w / 2.0) } else { 0.0 };
    format!(
        "M{x},{b} V{y1} Q{x},{y} {x1},{y} H{x2} Q{xr},{y} {xr},{y1} V{b} Z",
        b = y + h,
        y1 = y + r,
        x1 = x + r,
        x2 = x + w - r,
        xr = x + w,
    )
}

/// Stacked pass/fail bars per UTC day, every day of the period shown.
#[component]
fn DailyChart(daily: Vec<DmarcDay>, days: i64) -> impl IntoView {
    const W: f64 = 900.0;
    const H: f64 = 200.0;
    const LEFT: f64 = 40.0;
    const TOP: f64 = 10.0;
    const BOTTOM: f64 = 22.0;
    let today = js_sys::Date::now() as i64 / 1000 / DAY * DAY;
    let first = daily
        .first()
        .map_or(today, |d| d.day)
        .max(today - (days - 1) * DAY);
    let series: Vec<DmarcDay> = (0..=((today - first) / DAY))
        .map(|i| {
            let day = first + i * DAY;
            daily
                .iter()
                .find(|d| d.day == day)
                .cloned()
                .unwrap_or(DmarcDay {
                    day,
                    pass: 0,
                    fail: 0,
                })
        })
        .collect();
    let n = series.len().max(1);
    let top_val = nice_max(series.iter().map(|d| d.pass + d.fail).max().unwrap_or(0));
    let (plot_w, plot_h) = (W - LEFT - 4.0, H - TOP - BOTTOM);
    let base = TOP + plot_h;
    let band = plot_w / n as f64;
    let bw = (band * 0.7).clamp(1.0, 28.0);
    let scale = move |v: i64| v as f64 / top_val as f64 * plot_h;
    let hovered = RwSignal::new(None::<usize>);
    let tip_series = series.clone();

    let bars = series
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let x = LEFT + i as f64 * band + (band - bw) / 2.0;
            let hp = scale(d.pass);
            let hf = scale(d.fail);
            let gap = if hp > 0.0 && hf > 0.0 { 2.0 } else { 0.0 };
            let pass = (hp > 0.0).then(|| {
                view! { <path class="s1" d=bar_path(x, base - hp, bw, hp, hf == 0.0) /> }
            });
            let fail = (hf > 0.0).then(|| {
                let hf = (hf - gap).max(1.0);
                view! { <path class="s2" d=bar_path(x, base - hp - gap - hf, bw, hf, true) /> }
            });
            view! {
                <g>
                    {pass}
                    {fail}
                    <rect class="hit" class:on=move || hovered.get() == Some(i)
                        x=LEFT + i as f64 * band y=TOP width=band height=plot_h
                        on:mouseenter=move |_| hovered.set(Some(i)) />
                </g>
            }
        })
        .collect_view();
    let grid = [0, top_val / 2, top_val]
        .into_iter()
        .map(|v| {
            let y = base - scale(v);
            view! {
                <line class=if v == 0 { "axis" } else { "grid" } x1=LEFT x2=W - 4.0 y1=y y2=y />
                <text class="tick" x=LEFT - 6.0 y=y + 4.0 text-anchor="end">{num(v)}</text>
            }
        })
        .collect_view();
    let mut ticks = vec![0];
    if n > 2 {
        ticks.push(n / 2);
    }
    if n > 1 {
        ticks.push(n - 1);
    }
    let labels = ticks
        .into_iter()
        .map(|i| {
            let anchor = if i == 0 {
                "start"
            } else if i == n - 1 {
                "end"
            } else {
                "middle"
            };
            let x = match anchor {
                "start" => LEFT + i as f64 * band,
                "end" => LEFT + (i + 1) as f64 * band,
                _ => LEFT + (i as f64 + 0.5) * band,
            };
            view! {
                <text class="tick" x=x y=H - 6.0 text-anchor=anchor>{util::utc_day(series[i].day)}</text>
            }
        })
        .collect_view();
    let table_rows = series
        .iter()
        .rev()
        .filter(|d| d.pass + d.fail > 0)
        .map(|d| {
            view! {
                <tr>
                    <td>{util::utc_day(d.day)}</td>
                    <td class="num">{num(d.pass)}</td>
                    <td class="num">{num(d.fail)}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <div class="legend">
            <span><i class="key s1"></i>{t("dmarc.col.pass")}</span>
            <span><i class="key s2"></i>{t("dmarc.col.fail")}</span>
        </div>
        <div class="chart" on:mouseleave=move |_| hovered.set(None)>
            <svg viewBox=format!("0 0 {W} {H}") role="img" aria-label=t("dmarc.daily")>
                {grid}
                {bars}
                {labels}
            </svg>
            {move || hovered.get().map(|i| {
                let d = &tip_series[i];
                let left = (LEFT + (i as f64 + 0.5) * band) / W * 100.0;
                let flip = i * 2 >= n;
                view! {
                    <div class="chart-tip" class:flip=flip style=format!("left: {left:.2}%")>
                        <div><b>{util::utc_day(d.day)}</b></div>
                        <div class="tip-row"><span><i class="key s1"></i>{t("dmarc.col.pass")}</span><b>{num(d.pass)}</b></div>
                        <div class="tip-row"><span><i class="key s2"></i>{t("dmarc.col.fail")}</span><b>{num(d.fail)}</b></div>
                    </div>
                }
            })}
        </div>
        <details>
            <summary class="small">{t("dmarc.show_table")}</summary>
            <div class="table-wrap">
            <table class="table">
                <thead><tr>
                    <th>{t("dmarc.col.day")}</th>
                    <th class="num">{t("dmarc.col.pass")}</th>
                    <th class="num">{t("dmarc.col.fail")}</th>
                </tr></thead>
                <tbody>{table_rows}</tbody>
            </table>
            </div>
        </details>
    }
}

#[component]
fn ReportDetail(d: DmarcReportDetail, on_back: impl Fn() + 'static) -> impl IntoView {
    let p = d.policy;
    let policy = format!(
        "p={} sp={} adkim={} aspf={} pct={}",
        p.p, p.sp, p.adkim, p.aspf, p.pct
    );
    view! {
        <div class="hrow spread">
            <h3>{format!("{} · {}", d.info.org, d.info.domain)}</h3>
            <button class="small" on:click=move |_| on_back()>{t("dmarc.back")}</button>
        </div>
        <p class="small">
            {format!("{} – {}", util::long_date(d.info.begin), util::long_date(d.info.end))}
            <br />
            <span class="muted">{t("dmarc.col.report_id")}": "</span><span class="mono">{d.info.report_id}</span>
            {(!d.email.is_empty()).then(|| view! { " · " {d.email.clone()} })}
            <br />
            <span class="muted">{t("dmarc.policy")}": "</span><span class="mono">{policy}</span>
        </p>
        <div class="table-wrap">
        <table class="table">
            <thead><tr>
                <th>{t("dmarc.col.source")}</th>
                <th class="num">{t("dmarc.col.messages")}</th>
                <th>{t("dmarc.col.disposition")}</th>
                <th>{t("dmarc.col.dkim")}</th>
                <th>{t("dmarc.col.spf")}</th>
                <th>{t("dmarc.col.header_from")}</th>
                <th>{t("dmarc.col.auth")}</th>
            </tr></thead>
            <tbody>
                {d.records.into_iter().map(|r| {
                    let auth = r.auth.iter().map(|a| {
                        let sel = if a.selector.is_empty() { String::new() } else { format!(" ({})", a.selector) };
                        format!("{} {} {}{}", a.method, a.domain, a.result, sel)
                    }).collect::<Vec<_>>().join("; ");
                    view! {
                        <tr>
                            <td class="mono">{r.source_ip}</td>
                            <td class="num">{num(r.count)}</td>
                            <td>{r.disposition}</td>
                            <td class=result_class(&r.dkim)>{r.dkim.clone()}</td>
                            <td class=result_class(&r.spf)>{r.spf.clone()}</td>
                            <td>{r.header_from}</td>
                            <td class="small mono">{auth}</td>
                        </tr>
                    }
                }).collect_view()}
            </tbody>
        </table>
        </div>
    }
}

#[component]
fn FailureList(f: Vec<DmarcFailure>) -> impl IntoView {
    let expanded = RwSignal::new(None::<i64>);
    view! {
        <div class="table-wrap">
        <table class="table">
            <thead><tr>
                <th>{t("dmarc.col.received")}</th>
                <th>{t("dmarc.col.domain")}</th>
                <th>{t("dmarc.col.source")}</th>
                <th>{t("dmarc.col.failure")}</th>
                <th>{t("dmarc.col.org")}</th>
            </tr></thead>
            <tbody>
                {f.into_iter().map(|x| {
                    let id = x.id;
                    let toggle = move || expanded.update(|e| *e = if *e == Some(id) { None } else { Some(id) });
                    let (headers, report) = (x.headers, x.report);
                    view! {
                        <tr class="clickable" tabindex="0"
                            aria-expanded=move || (expanded.get() == Some(id)).to_string()
                            on:click=move |_| toggle()
                            on:keydown=move |ev| if ev.key() == "Enter" { toggle() }>
                            <td>{util::short_date(x.received_at)}</td>
                            <td>{x.domain}</td>
                            <td class="mono">{x.source_ip}</td>
                            <td>{x.auth_failure}</td>
                            <td>{x.reporter}</td>
                        </tr>
                        <Show when=move || expanded.get() == Some(id)>
                            <tr>
                                <td colspan="5">
                                    <p class="small muted">{t("dmarc.headers")}</p>
                                    <pre>{headers.clone()}</pre>
                                    <p class="small muted">{t("dmarc.feedback")}</p>
                                    <pre>{report.clone()}</pre>
                                </td>
                            </tr>
                        </Show>
                    }
                }).collect_view()}
            </tbody>
        </table>
        </div>
    }
}
