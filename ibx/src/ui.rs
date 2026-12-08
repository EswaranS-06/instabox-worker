use ansi_to_tui::IntoText;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{AppState, ModalState};
use crate::catalog::CommandCategory;

pub fn render(f: &mut Frame, state: &mut AppState) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),  // Top status bar
            Constraint::Min(6),     // Middle output pane (+ optional F1 help side panel)
            Constraint::Length(15), // Bottom palette + hint bar + command input
        ])
        .split(area);

    render_top_bar(f, chunks[0], state);

    if state.show_help_panel {
        let mid = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(chunks[1]);
        render_output_pane(f, mid[0], state);
        render_help_side_panel(f, mid[1], state);
    } else {
        render_output_pane(f, chunks[1], state);
    }

    render_command_bar(f, chunks[2], state);

    if !matches!(state.modal, ModalState::None) {
        render_modal(f, area, state);
    }
}

fn render_top_bar(f: &mut Frame, area: Rect, state: &AppState) {
    let mut spans = Vec::new();
    match &state.active_account {
        Some(acc) => {
            let dot_color = match acc.last_ok {
                Some(true) => Color::Green,
                Some(false) => Color::Red,
                None => Color::DarkGray,
            };
            spans.push(Span::styled(
                "● ",
                Style::default().fg(dot_color).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(
                acc.name.clone(),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ));
            let org_part = acc
                .org_id
                .as_deref()
                .map(|o| format!(" · {o}"))
                .unwrap_or_default();
            spans.push(Span::styled(
                format!(" ({}{})", acc.masked_key, org_part),
                Style::default().fg(Color::Cyan),
            ));
        }
        None => {
            spans.push(Span::styled("● ", Style::default().fg(Color::DarkGray)));
            spans.push(Span::styled(
                "No account (run account add)",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ));
        }
    }

    spans.push(Span::styled(
        format!(" | {}", state.cli_version),
        Style::default().fg(Color::Gray),
    ));

    if let Some(ref usage) = state.plan_usage {
        spans.push(Span::styled(
            format!(" | {}", usage.format_top_bar()),
            Style::default().fg(Color::Green),
        ));
    }

    let right = if let Some(ref run_lbl) = state.running_label {
        format!(" | RUNNING: {run_lbl} (Ctrl+C cancel)")
    } else if let Some(ref notice) = state.status_notice {
        format!(" | {notice}")
    } else {
        format!(" | {}", state.last_command_summary)
    };
    spans.push(Span::styled(right, Style::default().fg(Color::DarkGray)));

    let bar = Paragraph::new(Line::from(spans)).style(Style::default().bg(Color::Rgb(24, 32, 44)));
    f.render_widget(bar, area);
}

fn render_output_pane(f: &mut Frame, area: Rect, state: &AppState) {
    let inner_height = area.height.saturating_sub(2) as usize;
    let total = state.output.len();
    let end = total.saturating_sub(state.scroll_from_bottom);
    let start = end.saturating_sub(inner_height.max(1));

    let mut lines: Vec<Line> = Vec::with_capacity(end.saturating_sub(start));
    for line in state.output.iter().skip(start).take(end - start) {
        match line.as_bytes().into_text() {
            Ok(txt) => {
                if let Some(first) = txt.lines.into_iter().next() {
                    lines.push(first);
                } else {
                    lines.push(Line::raw(""));
                }
            }
            Err(_) => lines.push(Line::raw(line.clone())),
        }
    }

    let scroll_badge = if state.scroll_from_bottom > 0 {
        format!(" Output (scrolled -{}) ", state.scroll_from_bottom)
    } else {
        " Output ".to_string()
    };
    let widget = Paragraph::new(Text::from(lines))
        .block(
            Block::default()
                .title(scroll_badge)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Rgb(45, 62, 80))),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(widget, area);
}

fn render_help_side_panel(f: &mut Frame, area: Rect, state: &AppState) {
    let (title, body) = match state.highlighted_command() {
        Some(cmd) if !cmd.raw_help.trim().is_empty() => {
            (format!(" Help: instabox {} (F1/? close) ", cmd.id), cmd.raw_help.clone())
        }
        Some(cmd) => (
            format!(" Help: {} (F1/? close) ", cmd.id),
            format!(
                "{}\n\nSynopsis:\n  {}\n\nKeybindings:\n  Ctrl+A / F2   Account switcher\n  Ctrl+R        Refresh metadata\n  Ctrl+C        Cancel command\n  Ctrl+Q        Quit\n  PgUp/PgDn     Scroll output\n  y / Ctrl+Y    Copy output (OSC52)",
                cmd.description, cmd.synopsis
            ),
        ),
        None => (
            " Help (F1/? close) ".to_string(),
            "Select a command to view its --help text.".to_string(),
        ),
    };
    let p = Paragraph::new(body)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_hint_bar(f: &mut Frame, area: Rect, state: &mut AppState) {
    let Some(hint) = state.current_hint() else {
        let p = Paragraph::new(Line::styled(
            "Type any instabox command; unmatched text runs as `instabox <text>`",
            Style::default().fg(Color::DarkGray),
        ))
        .block(
            Block::default()
                .title(" Hint ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Rgb(55, 75, 95))),
        );
        f.render_widget(p, area);
        return;
    };

    let mut sig_spans = Vec::new();
    for (idx, (text, is_cur, is_req)) in hint.slots.iter().enumerate() {
        if idx > 0 {
            sig_spans.push(Span::raw(" "));
        }
        let style = if *is_cur {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else if *is_req {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else if idx == 0 {
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        let wrapped = if *is_cur {
            format!(
                "[‹{}›]",
                text.trim_matches(|c| c == '<' || c == '>' || c == '*')
            )
        } else {
            text.clone()
        };
        sig_spans.push(Span::styled(wrapped, style));
    }

    let mut lines = vec![
        Line::from(sig_spans),
        Line::styled(hint.slot_description, Style::default().fg(Color::Cyan)),
    ];
    if let Some(ex) = hint.example {
        lines.push(Line::styled(
            format!("Example: {ex}"),
            Style::default().fg(Color::DarkGray),
        ));
    }

    let p = Paragraph::new(Text::from(lines)).block(
        Block::default()
            .title(" What next? ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Rgb(55, 85, 115))),
    );
    f.render_widget(p, area);
}

fn render_command_bar(f: &mut Frame, area: Rect, state: &mut AppState) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(4),    // Suggestion list
            Constraint::Length(5), // Always-visible hint bar above input
            Constraint::Length(3), // Input box
        ])
        .split(area);

    if let Some(ref sess) = state.arg_session.clone() {
        let suggestions = state.arg_suggestions();
        let req_count = sess.command.args.iter().filter(|a| a.required).count();
        let step_label = if let Some(ref fl) = sess.active_flag {
            let k = fl
                .kind
                .as_ref()
                .map(|x| x.label())
                .unwrap_or_else(|| "value".to_string());
            format!("Flag {} ({k}) — Enter set, Esc cancel", fl.name)
        } else if let Some(arg) = sess.command.args.get(sess.step_index) {
            let step_total = req_count.max(sess.command.args.len());
            format!(
                "Step {}/{}: {} ({}) — Enter pick/next, Tab complete, Esc back",
                sess.step_index + 1,
                step_total,
                if arg.required {
                    format!("*{}", arg.name)
                } else {
                    arg.name.clone()
                },
                arg.kind.label()
            )
        } else {
            "Flags & optional slots — Tab inserts flag, Enter runs".to_string()
        };

        let items: Vec<ListItem> = suggestions
            .iter()
            .take(8)
            .enumerate()
            .map(|(i, s)| {
                let style = if i == sess.selected_suggestion {
                    Style::default()
                        .bg(Color::Rgb(40, 66, 98))
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::Gray)
                };
                ListItem::new(Line::styled(format!("  {s}"), style))
            })
            .collect();

        let list = List::new(items).block(
            Block::default()
                .title(format!(" {step_label} "))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        );
        f.render_widget(list, split[0]);
        render_hint_bar(f, split[1], state);

        let preview = format!(
            "instabox {} {} {}",
            sess.command.path.join(" "),
            sess.collected_args.join(" "),
            sess.current_input
        );
        let input_box = Paragraph::new(preview.trim().to_string()).block(
            Block::default()
                .title(" Command Preview ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::LightBlue)),
        );
        f.render_widget(input_box, split[2]);
        return;
    }

    let visible_height = split[0].height.saturating_sub(2) as usize;
    let total_matches = state.filtered.len();
    let offset = if state.selected_cmd >= visible_height && visible_height > 0 {
        state.selected_cmd + 1 - visible_height
    } else {
        0
    };

    let mut items: Vec<ListItem> = Vec::new();
    if state.filtered.is_empty() && !state.input.trim().is_empty() {
        items.push(ListItem::new(Line::from(vec![
            Span::styled(
                "  Run as: ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("instabox {}", state.input.trim()),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ])));
    } else {
        for (vis_idx, sc) in state
            .filtered
            .iter()
            .enumerate()
            .skip(offset)
            .take(visible_height.max(1))
        {
            let cmd = &state.commands[sc.index];
            let is_sel = vis_idx == state.selected_cmd;
            let cat_color = match cmd.category {
                CommandCategory::InstaBoxCli => Color::Cyan,
                CommandCategory::Accounts => Color::Magenta,
                CommandCategory::App => Color::Yellow,
            };

            let mut spans = vec![
                Span::styled(
                    if is_sel { "▸ " } else { "  " },
                    Style::default().fg(Color::Yellow),
                ),
                Span::styled(
                    format!("[{:<12}] ", cmd.category.label()),
                    Style::default().fg(cat_color).add_modifier(Modifier::BOLD),
                ),
            ];

            for (ci, ch) in cmd.id.chars().enumerate() {
                let matched = sc.matched_indices.contains(&(ci as u32));
                let st = if matched {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD)
                };
                spans.push(Span::styled(ch.to_string(), st));
            }

            let sig_tail = cmd
                .synopsis
                .strip_prefix(&cmd.id)
                .unwrap_or("")
                .trim_start();
            if !sig_tail.is_empty() {
                spans.push(Span::styled(
                    format!(" {sig_tail}"),
                    Style::default().fg(Color::LightCyan),
                ));
            }

            let used_len = cmd.id.chars().count()
                + if sig_tail.is_empty() {
                    0
                } else {
                    sig_tail.chars().count() + 1
                };
            let pad = 34usize.saturating_sub(used_len).max(2);
            spans.push(Span::raw(" ".repeat(pad)));
            spans.push(Span::styled(
                cmd.description.clone(),
                Style::default().fg(if cmd.requires_signin {
                    Color::DarkGray
                } else {
                    Color::Gray
                }),
            ));
            if !cmd.keybinding.is_empty() {
                spans.push(Span::styled(
                    format!("  ({})", cmd.keybinding),
                    Style::default().fg(Color::Green),
                ));
            }

            let line = Line::from(spans);
            let item = if is_sel {
                ListItem::new(line).style(Style::default().bg(Color::Rgb(36, 52, 74)))
            } else {
                ListItem::new(line)
            };
            items.push(item);
        }
    }

    let palette_title = format!(
        " Commands ({total_matches} shown · Up/Down move · Tab args · Enter run · F1/? help · Ctrl+A accounts) "
    );
    let list = List::new(items).block(
        Block::default()
            .title(palette_title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Rgb(45, 62, 80))),
    );
    f.render_widget(list, split[0]);
    render_hint_bar(f, split[1], state);

    let prompt = format!("> {}", state.input);
    let input_w = Paragraph::new(prompt).block(
        Block::default()
            .title(" Command Input (always focused) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::LightBlue)),
    );
    f.render_widget(input_w, split[2]);
}

fn centered_rect(percent_x: u16, height: u16, r: Rect) -> Rect {
    let w = (r.width * percent_x / 100).max(40).min(r.width);
    let h = height.min(r.height.saturating_sub(2));
    let x = r.x + (r.width.saturating_sub(w)) / 2;
    let y = r.y + (r.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

fn render_modal(f: &mut Frame, area: Rect, state: &AppState) {
    match &state.modal {
        ModalState::None => {}
        ModalState::AccountSwitcher { selected } => {
            let rect = centered_rect(76, 18, area);
            f.render_widget(Clear, rect);
            let active_id = state.active_account.as_ref().map(|a| a.id.as_str());
            let items: Vec<ListItem> = if state.accounts.is_empty() {
                vec![ListItem::new(
                    "No accounts configured. Press Esc and run account add.",
                )]
            } else {
                state
                    .accounts
                    .iter()
                    .enumerate()
                    .map(|(i, acc)| {
                        let dot_c = match acc.last_ok {
                            Some(true) => Color::Green,
                            Some(false) => Color::Red,
                            None => Color::DarkGray,
                        };
                        let marker = if Some(acc.id.as_str()) == active_id {
                            "* "
                        } else {
                            "  "
                        };
                        let oid = acc.org_id.as_deref().unwrap_or("-");
                        let line = Line::from(vec![
                            Span::styled("● ", Style::default().fg(dot_c)),
                            Span::styled(marker, Style::default().fg(Color::Cyan)),
                            Span::styled(
                                format!("{:<18} ", acc.name),
                                Style::default().add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                format!("{:<12} ", acc.masked_key),
                                Style::default().fg(Color::Cyan),
                            ),
                            Span::styled(
                                format!("{:<16} ", oid),
                                Style::default().fg(Color::Yellow),
                            ),
                            Span::styled(
                                format!("last: {}", acc.last_used.as_deref().unwrap_or("never")),
                                Style::default().fg(Color::DarkGray),
                            ),
                        ]);
                        let st = if i == *selected {
                            Style::default().bg(Color::Rgb(36, 52, 74))
                        } else {
                            Style::default()
                        };
                        ListItem::new(line).style(st)
                    })
                    .collect()
            };
            let list = List::new(items).block(
                Block::default()
                    .title(" Switch Account (Enter select, Esc cancel) ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
            f.render_widget(list, rect);
        }
        ModalState::AddAccount {
            name,
            key,
            focus_field,
            error,
            failed_once,
            ..
        } => {
            let rect = centered_rect(68, 14, area);
            f.render_widget(Clear, rect);
            let masked_input = "*".repeat(key.chars().count());
            let lines = vec![
                Line::raw(format!(
                    "{} Name (1-30 chars): {}",
                    if *focus_field == 0 { ">" } else { " " },
                    name
                )),
                Line::raw(format!(
                    "{} API Key: {}",
                    if *focus_field == 1 { ">" } else { " " },
                    masked_input
                )),
                Line::raw(""),
                Line::styled(
                    error.clone().unwrap_or_default(),
                    Style::default().fg(Color::Red),
                ),
                Line::styled(
                    if *failed_once {
                        "Tab switch field | Enter retry | F5 save anyway | Esc cancel"
                    } else {
                        "Tab switch field | Enter verify + fetch org_id & usage | Esc cancel"
                    },
                    Style::default().fg(Color::DarkGray),
                ),
            ];
            let add_title = if state.pending_onboard {
                " Account Onboard (Step 1/4: Verify Key & Org) "
            } else {
                " Add Account "
            };
            let p = Paragraph::new(Text::from(lines))
                .block(
                    Block::default()
                        .title(add_title)
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Cyan)),
                )
                .wrap(Wrap { trim: false });
            f.render_widget(p, rect);
        }
        ModalState::PickOrg {
            name,
            orgs,
            selected,
            ..
        } => {
            let rect = centered_rect(72, 16, area);
            f.render_widget(Clear, rect);
            let items: Vec<ListItem> = orgs
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    let pin = if o.pinned { "[PINNED] " } else { "         " };
                    let line = Line::from(vec![
                        Span::styled(
                            pin,
                            Style::default()
                                .fg(Color::Green)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(format!("{} ", o.id), Style::default().fg(Color::Yellow)),
                        Span::raw(format!("{} ({}, {})", o.name, o.kind, o.tier)),
                    ]);
                    let st = if i == *selected {
                        Style::default().bg(Color::Rgb(36, 52, 74))
                    } else {
                        Style::default()
                    };
                    ListItem::new(line).style(st)
                })
                .collect();
            let list = List::new(items).block(
                Block::default()
                    .title(format!(" Pick Org for {name} (Enter select, Esc cancel) "))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
            f.render_widget(list, rect);
        }
        ModalState::RotateKey {
            account_idx,
            new_key,
            focus_field,
            error,
            ..
        } => {
            let rect = centered_rect(68, 13, area);
            f.render_widget(Clear, rect);
            let acc_lbl = state
                .accounts
                .get(*account_idx)
                .map(|a| format!("{} ({})", a.name, a.masked_key))
                .unwrap_or_default();
            let masked_input = "*".repeat(new_key.chars().count());
            let lines = vec![
                Line::raw(format!(
                    "{} Account (Up/Down): {}",
                    if *focus_field == 0 { ">" } else { " " },
                    acc_lbl
                )),
                Line::raw(format!(
                    "{} New API Key: {}",
                    if *focus_field == 1 { ">" } else { " " },
                    masked_input
                )),
                Line::raw(""),
                Line::styled(
                    error.clone().unwrap_or_default(),
                    Style::default().fg(Color::Red),
                ),
                Line::styled(
                    "Tab switch | Enter verify & check org_id before replacing | Esc cancel",
                    Style::default().fg(Color::DarkGray),
                ),
            ];
            let p = Paragraph::new(Text::from(lines)).block(
                Block::default()
                    .title(" Rotate API Key ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
            f.render_widget(p, rect);
        }
        ModalState::ConfirmRotateOrgMismatch {
            account_name,
            old_org_id,
            new_org,
            ..
        } => {
            let rect = centered_rect(70, 12, area);
            f.render_widget(Clear, rect);
            let lines = vec![
                Line::styled(
                    format!("WARNING: Org mismatch while rotating '{account_name}'!"),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Line::raw(format!("  Stored org_id : {old_org_id}")),
                Line::raw(format!(
                    "  New key org_id: {} ({}, {})",
                    new_org.id, new_org.kind, new_org.tier
                )),
                Line::raw(""),
                Line::styled(
                    "Enter replace key & update org_id | Esc cancel (keeps old key)",
                    Style::default().fg(Color::DarkGray),
                ),
            ];
            let p = Paragraph::new(Text::from(lines)).block(
                Block::default()
                    .title(" Confirm Org Change ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Yellow)),
            );
            f.render_widget(p, rect);
        }
        ModalState::RemoveAccount {
            account_idx,
            confirm_text,
            focus_field,
            error,
        } => {
            let rect = centered_rect(68, 13, area);
            f.render_widget(Clear, rect);
            let acc_lbl = state
                .accounts
                .get(*account_idx)
                .map(|a| format!("{} ({})", a.name, a.masked_key))
                .unwrap_or_default();
            let lines = vec![
                Line::raw(format!(
                    "{} Account (Up/Down): {}",
                    if *focus_field == 0 { ">" } else { " " },
                    acc_lbl
                )),
                Line::raw(format!(
                    "{} Type exact name: {}",
                    if *focus_field == 1 { ">" } else { " " },
                    confirm_text
                )),
                Line::raw(""),
                Line::styled(
                    error.clone().unwrap_or_default(),
                    Style::default().fg(Color::Red),
                ),
                Line::styled(
                    "Tab switch | Enter confirm removal | Esc cancel",
                    Style::default().fg(Color::DarkGray),
                ),
            ];
            let p = Paragraph::new(Text::from(lines)).block(
                Block::default()
                    .title(" Remove Account ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Red)),
            );
            f.render_widget(p, rect);
        }
        ModalState::AccountOrg {
            account_idx,
            status,
        } => {
            let rect = centered_rect(72, 13, area);
            f.render_widget(Clear, rect);
            let acc = state.accounts.get(*account_idx);
            let lines = if let Some(a) = acc {
                let oid = a.org_id.as_deref().unwrap_or("<not stored>");
                vec![
                    Line::raw(format!("Account (Up/Down): {} ({})", a.name, a.masked_key)),
                    Line::styled(
                        format!("Stored org_id: {oid}"),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Line::raw(""),
                    Line::styled(
                        status.clone().unwrap_or_default(),
                        Style::default().fg(Color::Green),
                    ),
                    Line::styled(
                        "Enter/C copy org_id & print Worker cmd | R refresh from API | Esc close",
                        Style::default().fg(Color::DarkGray),
                    ),
                ]
            } else {
                vec![Line::raw("No accounts.")]
            };
            let p = Paragraph::new(Text::from(lines)).block(
                Block::default()
                    .title(" Account Org ID ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
            f.render_widget(p, rect);
        }
        ModalState::ImportAccounts {
            path,
            replace,
            dry_run,
            focus_field,
            error,
            running,
        } => {
            let rect = centered_rect(76, 14, area);
            f.render_widget(Clear, rect);
            let f0 = if *focus_field == 0 { ">" } else { " " };
            let f1 = if *focus_field == 1 { ">" } else { " " };
            let f2 = if *focus_field == 2 { ">" } else { " " };
            let rep_mark = if *replace { "x" } else { " " };
            let dry_mark = if *dry_run { "x" } else { " " };
            let mut lines = vec![
                Line::raw("JSON format: {\"E02\":\"ibk_...\",\"E27\":\"ibk_...\"}"),
                Line::raw(""),
                Line::styled(
                    format!("{f0} File path : {path}"),
                    if *focus_field == 0 {
                        Style::default().fg(Color::Yellow)
                    } else {
                        Style::default()
                    },
                ),
                Line::styled(
                    format!("{f1} [{rep_mark}] --replace (overwrite existing name/org_id)"),
                    if *focus_field == 1 {
                        Style::default().fg(Color::Yellow)
                    } else {
                        Style::default()
                    },
                ),
                Line::styled(
                    format!("{f2} [{dry_mark}] --dry-run (verify only, do not write vault)"),
                    if *focus_field == 2 {
                        Style::default().fg(Color::Yellow)
                    } else {
                        Style::default()
                    },
                ),
                Line::raw(""),
            ];
            if *running {
                lines.push(Line::styled(
                    "Verifying keys and importing...",
                    Style::default().fg(Color::Cyan),
                ));
            } else if let Some(err) = error {
                lines.push(Line::styled(err.clone(), Style::default().fg(Color::Red)));
            }
            lines.push(Line::styled(
                "Tab/Arrows move | Space toggle | Enter import | Esc cancel",
                Style::default().fg(Color::DarkGray),
            ));
            let p = Paragraph::new(Text::from(lines)).block(
                Block::default()
                    .title(" Bulk Account Import ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
            f.render_widget(p, rect);
        }
        ModalState::OnboardConfirmWebhook {
            account_name,
            org_id,
            typed,
            error,
            ..
        } => {
            let rect = centered_rect(76, 15, area);
            f.render_widget(Clear, rect);
            let label = crate::worker::worker_label(account_name);
            let env_note = match crate::worker::check_worker_sync_env() {
                Ok(_) => "Worker env vars (CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, ENCRYPTION_KEY): OK".to_string(),
                Err(e) => e.to_string(),
            };
            let lines = vec![
                Line::styled(
                    format!("Account: {account_name} (LABEL={label}) · org_id: {org_id}"),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Line::raw(format!(
                    "Webhook URL: {}/ (events: sandbox.* & snapshot.*)",
                    state.worker_base_url.trim_end_matches('/')
                )),
                Line::styled(env_note, Style::default().fg(Color::Cyan)),
                Line::raw(format!(
                    "Type 'yes' to create webhook & push to Worker D1: {typed}"
                )),
                Line::raw(""),
                Line::styled(
                    error.clone().unwrap_or_default(),
                    Style::default().fg(Color::Red),
                ),
                Line::styled(
                    "Enter continue | Esc stop (keeps account in local vault)",
                    Style::default().fg(Color::DarkGray),
                ),
            ];
            let p = Paragraph::new(Text::from(lines))
                .block(
                    Block::default()
                        .title(" Onboard Step 2/4: Webhook + Worker D1 Sync ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Cyan)),
                )
                .wrap(Wrap { trim: false });
            f.render_widget(p, rect);
        }
        ModalState::ConfirmDestructive {
            cmd_label,
            expected_target,
            typed,
            error,
            ..
        } => {
            let rect = centered_rect(68, 12, area);
            f.render_widget(Clear, rect);
            let lines = vec![
                Line::styled(
                    format!("Command: {cmd_label}"),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Line::raw(format!(
                    "Type '{expected_target}' or 'yes' to confirm: {typed}"
                )),
                Line::raw(""),
                Line::styled(
                    error.clone().unwrap_or_default(),
                    Style::default().fg(Color::Red),
                ),
                Line::styled(
                    "Enter confirm | Esc cancel",
                    Style::default().fg(Color::DarkGray),
                ),
            ];
            let p = Paragraph::new(Text::from(lines)).block(
                Block::default()
                    .title(" Confirm Destructive Action ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Red)),
            );
            f.render_widget(p, rect);
        }
    }
}
