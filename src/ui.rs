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
            Constraint::Min(6),     // Middle scrollable output
            Constraint::Length(12), // Bottom always-visible command palette + input
        ])
        .split(area);

    render_top_bar(f, chunks[0], state);
    render_output_pane(f, chunks[1], state);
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
            spans.push(Span::styled(
                format!(" ({})", acc.masked_key),
                Style::default().fg(Color::Cyan),
            ));
        }
        None => {
            spans.push(Span::styled("● ", Style::default().fg(Color::DarkGray)));
            spans.push(Span::styled(
                "No account (run add-account)",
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

fn render_command_bar(f: &mut Frame, area: Rect, state: &mut AppState) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(3)])
        .split(area);

    if let Some(ref sess) = state.arg_session.clone() {
        let suggestions = state.arg_suggestions();
        let step_label = sess
            .command
            .args
            .get(sess.step_index)
            .map(|a| {
                format!(
                    "Arg {}: {} (Enter to accept/run, Tab complete, Esc cancel)",
                    sess.step_index + 1,
                    a.name
                )
            })
            .unwrap_or_else(|| {
                "Optional flags (Enter to run, Tab complete, Esc cancel)".to_string()
            });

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
        f.render_widget(input_box, split[1]);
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

            let pad = 22usize.saturating_sub(cmd.id.chars().count());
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
        " Commands ({total_matches} shown · Up/Down move · Tab args · Enter run · Ctrl+A accounts) "
    );
    let list = List::new(items).block(
        Block::default()
            .title(palette_title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Rgb(45, 62, 80))),
    );
    f.render_widget(list, split[0]);

    let prompt = format!("> {}", state.input);
    let input_w = Paragraph::new(prompt).block(
        Block::default()
            .title(" Command Input (always focused) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::LightBlue)),
    );
    f.render_widget(input_w, split[1]);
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
        ModalState::Help => {
            let rect = centered_rect(72, 20, area);
            f.render_widget(Clear, rect);
            let lines = vec![
                Line::styled(
                    "ibx v2 Keybindings",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Line::raw("  Ctrl+A / F2   Account switcher (instant, zero network)"),
                Line::raw("  Ctrl+R        Refresh machines, snapshots, and plan usage"),
                Line::raw("  Ctrl+C        Cancel running command (SIGINT -> SIGKILL 2s)"),
                Line::raw("  Ctrl+Q        Quit ibx"),
                Line::raw("  PgUp / PgDn   Scroll output pane"),
                Line::raw("  y / Ctrl+Y    Copy last output via OSC52"),
                Line::raw("  ? / F1        Show this help"),
                Line::raw("  Up / Down     Navigate suggestions"),
                Line::raw("  Tab           Step into argument mode / complete"),
                Line::raw("  Enter         Run command"),
                Line::raw("  Esc           Clear input / close modal"),
            ];
            let p = Paragraph::new(Text::from(lines)).block(
                Block::default()
                    .title(" Help (Esc/Enter to close) ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
            f.render_widget(p, rect);
        }
        ModalState::AccountSwitcher { selected } => {
            let rect = centered_rect(70, 18, area);
            f.render_widget(Clear, rect);
            let active_id = state.active_account.as_ref().map(|a| a.id.as_str());
            let items: Vec<ListItem> = if state.accounts.is_empty() {
                vec![ListItem::new(
                    "No accounts configured. Press Esc and run add-account.",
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
                        let line = Line::from(vec![
                            Span::styled("● ", Style::default().fg(dot_c)),
                            Span::styled(marker, Style::default().fg(Color::Cyan)),
                            Span::styled(
                                format!("{:<22} ", acc.name),
                                Style::default().add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                format!("{:<12} ", acc.masked_key),
                                Style::default().fg(Color::Cyan),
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
                        "Tab switch field | Enter retry verify | F5 save anyway | Esc cancel"
                    } else {
                        "Tab switch field | Enter verify via whoami & save | Esc cancel"
                    },
                    Style::default().fg(Color::DarkGray),
                ),
            ];
            let p = Paragraph::new(Text::from(lines))
                .block(
                    Block::default()
                        .title(" Add Account ")
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Cyan)),
                )
                .wrap(Wrap { trim: false });
            f.render_widget(p, rect);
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
                    "Tab switch | Enter verify before replacing old key | Esc cancel",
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
