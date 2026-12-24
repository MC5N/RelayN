//! Off-screen only. No service, live adapter, ETW subscription or user profile.
use super::*;
use gpui::{size, HeadlessAppContext};
fn fixture(cx: &mut Context<RelayApp>) -> RelayApp {
    let mut s = AppState::default();
    s.proxies.push(ProxyEndpoint {
        id: "demo".into(),
        name: "Local SOCKS".into(),
        host: "127.0.0.1".into(),
        port: 1080,
        protocol: ProxyProtocol::Socks5,
        username: None,
        password_ref: None,
        enabled: true,
        health: Health::Unknown,
        latency_ms: None,
    });
    s.rules.push(model::localhost_rule());
    s.rules.push(RouteRule {
        id: "web".into(),
        order: 2,
        name: "Browser".into(),
        process_pattern: Some("browser.exe".into()),
        action: RouteAction::Proxy,
        proxy_id: Some("demo".into()),
        ..model::default_rule()
    });
    let engine = rule_engine::RuleEngine::new(&s);
    let path = std::env::temp_dir().join(format!("{}-ui.json", next_id("relay")));
    let mut app = RelayApp::with_sources(
        s,
        ProfileStore::new(path),
        None,
        engine,
        observer::ConnectionObserver::idle(),
        net_events::NetEvents::idle(),
        cx,
    );
    let m = &mut app.monitor;
    m.trace = true;
    m.rates = [20480, 573440];
    m.totals = [372819, 8321092];
    m.processed = 16;
    m.active = 12;
    let now = UNIX_EPOCH + Duration::from_secs(1780000000);
    m.now = Some(now);
    for i in 0..16u64 {
        let process = ["browser.exe", "mail.exe", "player.exe", "sync.exe"][i as usize % 4];
        let target = format!("node-{}.example.test:443", i + 1);
        let decision = if i % 4 == 0 {
            "Browser : Local SOCKS"
        } else {
            "Default : Direct"
        };
        m.rows.push(monitor::Row {
            id: i,
            flow: None,
            process: process.into(),
            pid: Some(1024 + i as u32),
            protocol: "TCP",
            target: target.clone(),
            decision: decision.into(),
            state: if i > 11 {
                "关闭".into()
            } else {
                String::new()
            },
            source: "127.0.0.1:10002".parse().unwrap(),
            destination: "192.0.2.1:443".parse().unwrap(),
            at: now - Duration::from_secs(i * 39 + 2),
            ended: i > 11,
            failed: false,
            bytes: Some([1411 * (i + 1), 12001 * (i + 1)]),
        });
        m.push(now, 1, format!("+  {process}  {target}  TCP  {decision}"));
    }
    for i in 0..120u64 {
        m.samples.push_back([
            10000 + (i * 23777) % 84321,
            110000 + (i * i * 11071) % 360000,
        ]);
    }
    app
}

#[test]
fn menu_hover_context_clicks_and_theme_selection() -> anyhow::Result<()> {
    use desktop::Menu;
    use gpui::{point, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PlatformInput};
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(1180.), px(760.)), |w, cx| {
        cx.new(|cx| {
            let mut a = fixture(cx);
            a.state.settings.locale = Locale::ZhCn;
            a.state.settings.theme = ThemeMode::Light;
            a.apply_appearance(w);
            w.focus(&a.input_focus, cx);
            a
        })
    })?;
    let entity = window.entity(&test).unwrap();
    let handle = window.into();
    test.simulate_window_scale_factor_change(handle, 1.);
    let draw = |test: &mut HeadlessAppContext| -> anyhow::Result<()> {
        test.update_window(handle, |_, w, cx| {
            w.refresh();
            w.draw(cx).clear(cx);
        })?;
        test.run_until_parked();
        Ok(())
    };
    let input = |test: &mut HeadlessAppContext,
                 x: f32,
                 y: f32,
                 button: Option<MouseButton>,
                 ms|
     -> anyhow::Result<_> {
        let position = point(px(x), px(y));
        test.update_window(handle, |_, w, cx| {
            w.dispatch_event(
                PlatformInput::MouseMove(MouseMoveEvent {
                    position,
                    ..Default::default()
                }),
                cx,
            );
            if let Some(button) = button {
                w.dispatch_event(
                    PlatformInput::MouseDown(MouseDownEvent {
                        position,
                        button,
                        click_count: 1,
                        ..Default::default()
                    }),
                    cx,
                );
                w.dispatch_event(
                    PlatformInput::MouseUp(MouseUpEvent {
                        position,
                        button,
                        click_count: 1,
                        ..Default::default()
                    }),
                    cx,
                );
            }
        })?;
        test.run_until_parked();
        test.advance_clock(Duration::from_millis(ms));
        test.run_until_parked();
        draw(test)?;
        Ok(test.update(|cx| entity.read(cx).desk.menu.map(|(menu, _)| menu)))
    };
    let save = |test: &mut HeadlessAppContext, label: &str| -> anyhow::Result<()> {
        if let Some(dir) = std::env::var_os("RELAY_TEST_FRAMES") {
            std::fs::create_dir_all(&dir)?;
            std::fs::write(
                PathBuf::from(dir).join(format!("1180x760-{label}.bgra")),
                test.capture_screenshot(handle)?.as_bytes(),
            )?;
        }
        Ok(())
    };
    draw(&mut test)?;
    let left = Some(MouseButton::Left);
    assert_eq!(
        input(&mut test, 875., 18., None, 230)?,
        Some(Menu::Appearance)
    );
    save(&mut test, "Light-theme-menu")?;
    assert_eq!(
        input(&mut test, 975., 18., None, 10)?,
        Some(Menu::Languages)
    );
    save(&mut test, "Light-language-menu")?;
    assert_eq!(input(&mut test, 918., 87., left, 20)?, None);
    assert_eq!(
        test.update(|cx| entity
            .read(cx)
            .profile_store
            .load()
            .unwrap()
            .settings
            .locale),
        Locale::En
    );
    assert_eq!(
        input(&mut test, 875., 18., left, 20)?,
        Some(Menu::Appearance)
    );
    assert_eq!(input(&mut test, 820., 116., left, 20)?, None);
    assert_eq!(
        test.update(|cx| entity.read(cx).state.settings.theme),
        ThemeMode::Dark
    );
    save(&mut test, "Dark-english")?;
    assert_eq!(
        input(&mut test, 975., 18., left, 20)?,
        Some(Menu::Languages)
    );
    assert_eq!(input(&mut test, 923., 51., left, 20)?, None);
    assert_eq!(
        test.update(|cx| entity.read(cx).state.settings.locale),
        Locale::ZhCn
    );
    assert_eq!(
        input(&mut test, 875., 18., left, 20)?,
        Some(Menu::Appearance)
    );
    assert_eq!(input(&mut test, 820., 84., left, 20)?, None);
    assert_eq!(
        test.update(|cx| entity.read(cx).state.settings.theme),
        ThemeMode::Light
    );
    let input = |test: &mut HeadlessAppContext, x, y: f32, button, ms| {
        input(test, x, y + titlebar::HEIGHT, button, ms)
    };
    assert_eq!(input(&mut test, 30., 12., None, 80)?, None);
    assert_eq!(input(&mut test, 100., 12., None, 210)?, Some(Menu::Profile));
    assert_eq!(input(&mut test, 165., 12., None, 1)?, Some(Menu::Log));
    assert_eq!(input(&mut test, 168., 50., None, 320)?, Some(Menu::Log));
    assert_eq!(input(&mut test, 600., 380., None, 320)?, None);
    assert_eq!(input(&mut test, 32., 46., None, 10)?, None);
    let before = test.capture_screenshot(handle)?;
    assert_eq!(input(&mut test, 32., 46., None, 850)?, None);
    let after = test.capture_screenshot(handle)?;
    assert!(
        before.as_bytes() != after.as_bytes(),
        "tooltip should appear"
    );
    save(&mut test, "Light-tooltip")?;
    let right = Some(MouseButton::Right);
    assert_eq!(input(&mut test, 480., 12., right, 20)?, Some(Menu::Quick));
    save(&mut test, "Light-quick")?;
    assert_eq!(
        input(&mut test, 713., 54., Some(MouseButton::Left), 20)?,
        None
    );
    test.update(|cx| {
        let a = entity.read(cx);
        assert_eq!(a.state.settings.theme, ThemeMode::Dark);
        assert_eq!(
            a.profile_store.load().unwrap().settings.theme,
            ThemeMode::Dark
        );
    });
    assert_eq!(
        input(&mut test, 158., 134., right, 20)?,
        Some(Menu::Connection)
    );
    save(&mut test, "Dark-connection")?;
    assert_eq!(input(&mut test, 900., 640., right, 20)?, Some(Menu::Output));
    save(&mut test, "Dark-output")?;
    assert_eq!(input(&mut test, 30., 12., None, 280)?, Some(Menu::Output));
    assert_eq!(input(&mut test, 480., 12., right, 20)?, Some(Menu::Quick));
    assert_eq!(
        input(&mut test, 540., 114., Some(MouseButton::Left), 20)?,
        None
    );
    assert!(!test.update(|cx| entity
        .read(cx)
        .profile_store
        .load()
        .unwrap()
        .settings
        .minimize_to_tray));
    assert_eq!(input(&mut test, 480., 12., right, 20)?, Some(Menu::Quick));
    assert_eq!(
        input(&mut test, 540., 139., Some(MouseButton::Left), 20)?,
        None
    );
    assert!(test.update(|cx| entity
        .read(cx)
        .profile_store
        .load()
        .unwrap()
        .settings
        .close_to_tray));
    test.update(|cx| {
        let _ = std::fs::remove_file(entity.read(cx).profile_store.path());
    });
    test.update_window(handle, |_, w, _| w.remove_window())?;
    Ok(())
}

#[test]
fn themed_window_and_dialogs_render_offscreen() -> anyhow::Result<()> {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    for (width, height, locale, mode) in [
        (1180, 760, Locale::ZhCn, ThemeMode::Light),
        (1180, 760, Locale::ZhCn, ThemeMode::Dark),
        (940, 610, Locale::En, ThemeMode::Light),
        (940, 610, Locale::En, ThemeMode::Dark),
    ] {
        let window = test.open_window(size(px(width as f32), px(height as f32)), |w, cx| {
            cx.new(|cx| {
                let mut a = fixture(cx);
                a.state.settings.locale = locale;
                a.state.settings.theme = mode;
                a.apply_appearance(w);
                w.focus(&a.input_focus, cx);
                a
            })
        })?;
        let entity = window.entity(&test).unwrap();
        let handle = window.into();
        test.simulate_window_scale_factor_change(handle, 1.0);
        for (label, panel) in [
            ("main", Panel::Connections),
            ("menu", Panel::Connections),
            ("proxies", Panel::Proxies),
            ("proxy-edit", Panel::Proxies),
            ("rules", Panel::Rules),
            ("rule-edit", Panel::Rules),
            ("default", Panel::Rules),
            ("dns", Panel::Dns),
            ("chain", Panel::Chains),
            ("settings", Panel::Settings),
            ("history", Panel::Logs),
            ("tunnel", Panel::Tunnel),
        ] {
            test.update(|cx| {
                entity.update(cx, |a, cx| {
                    a.open_panel(panel, cx);
                    match label {
                        "menu" => {
                            a.desk.menu = Some((
                                desktop::Menu::Profile,
                                gpui::point(px(68.), px(titlebar::HEIGHT + 25.)),
                            ))
                        }
                        "rule-edit" => a.open_rule_editor(Some("web".into()), cx),
                        "proxy-edit" => a.open_proxy_editor(Some("demo".into()), cx),
                        "default" => a.open_rule_editor(Some(model::DEFAULT_RULE.to_owned()), cx),
                        "chain" => a.list_action("add", cx),
                        _ => {}
                    }
                })
            });
            for _ in 0..2 {
                test.update_window(handle, |_, w, cx| {
                    w.refresh();
                    w.draw(cx).clear(cx);
                })?;
                test.run_until_parked();
                test.advance_clock(Duration::from_millis(200));
            }
            let shot = test.capture_screenshot(handle)?;
            assert_eq!(shot.as_bytes().len(), width * height * 4);
            assert!(shot.pixels().iter().any(|p| p[0] != p[2]));
            if label == "main" {
                let dark_pixels = shot.pixels().iter().filter(|p| p[1] < 128).count();
                assert_eq!(dark_pixels > width * height / 2, mode == ThemeMode::Dark);
            }
            test.update(|cx| {
                entity.update(cx, |a, _cx| {
                    if label == "proxy-edit" {
                        assert_eq!(a.proxy_host, "127.0.0.1");
                        assert_eq!(a.proxy_password, "");
                        let selected = a.rule_name.clone();
                        assert!(selected.is_empty());
                    }
                    if label == "default" {
                        assert_eq!(a.rule_editing.as_deref(), Some(model::DEFAULT_RULE));
                        assert_eq!(a.rule_action, RouteAction::Direct);
                        assert!(
                            a.rule_process.is_empty()
                                && a.rule_host.is_empty()
                                && a.rule_ports.is_empty()
                        );
                        assert!(a.focus_pending.is_none());
                    }
                })
            });
            if let Some(dir) = std::env::var_os("RELAY_TEST_FRAMES") {
                std::fs::create_dir_all(&dir)?;
                std::fs::write(
                    PathBuf::from(dir).join(format!("{width}x{height}-{mode:?}-{label}.bgra")),
                    shot.as_bytes(),
                )?;
            }
        }
        // Switch in the same window, including a return to the platform preference.
        for choice in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::System, mode] {
            test.update_window(handle, |_, w, cx| {
                entity.update(cx, |a, cx| {
                    a.select_theme(choice, w, cx);
                    assert_eq!(a.state.settings.theme, choice);
                    let expected = Theme::new(choice.is_dark(w.appearance()));
                    assert_eq!(a.theme.canvas, expected.canvas);
                });
            })?;
        }
        test.update_window(handle, |_, w, cx| {
            entity.update(cx, |a, cx| {
                assert_eq!(a.profile_store.load().unwrap().settings.theme, mode);
                // Creating from a selected PID uses the standard rule editor and retains Default priority.
                a.monitor.selected = a.monitor.rows.first().map(|r| r.id);
                a.execute(desktop::Action::MakeRule, w, cx);
                assert!(a.rule_editor_open);
                assert_eq!(a.rule_process, "browser.exe");
                a.cancel_editor(cx);

                a.open_rule_editor(Some(model::DEFAULT_RULE.into()), cx);
                a.rule_action = RouteAction::Block;
                a.save_rule(cx);
                assert_eq!(a.state.rules.last().unwrap().id, model::DEFAULT_RULE);
                assert_eq!(a.state.rules.last().unwrap().action, RouteAction::Block);

                // Keep the interactive test entirely in its temporary profile.
                let mut current = a.state.clone();
                let saved = a.profile_store.save(&current);
                assert!(saved.is_ok());
                current.rules.pop();
                let persisted = a.profile_store.load().unwrap();
                assert_eq!(persisted.rules.len(), a.state.rules.len());
                assert_eq!(persisted.settings.theme, mode);
                assert!(persisted.settings.minimize_to_tray);
                assert!(!persisted.settings.close_to_tray);
                a.toggle_setting(SettingToggle::MinimizeToTray, cx);
                a.toggle_setting(SettingToggle::CloseToTray, cx);
                let updated = a.profile_store.load().unwrap();
                assert!(!updated.settings.minimize_to_tray);
                assert!(updated.settings.close_to_tray);
                a.open_panel(Panel::Chains, cx);
                a.list_action("add", cx);
                a.desk.chain.name = "upstream".into();
                a.desk.chain.members = vec!["demo".into()];
                a.save_chain(cx);
                assert_eq!(a.state.chains[0].name, "upstream");
                a.delete_pending = None;
                a.open_panel(Panel::Connections, cx);
                a.execute(desktop::Action::ClearLog, w, cx);
                assert!(a.monitor.log.is_empty());
                a.state.settings.minimize_to_tray = true;
                a.state.settings.close_to_tray = false;
                let path = a.profile_store.path().to_owned();
                let _ = std::fs::remove_file(path);
            })
        })?;
        test.update_window(handle, |_, window, _| window.remove_window())?;
        test.run_until_parked();
    }
    Ok(())
}
