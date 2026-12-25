//! Off-screen only. No service, live adapter, ETW subscription or user profile.
use super::*;
use gpui::{size, HeadlessAppContext};

static CREDENTIAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn last_proxy_stops_system_mode_and_editor_preserves_password_spaces() {
    use crate::core::proxy_service::CredentialProvider;
    use platform::credentials::WindowsCredentialProvider;
    use platform::PlatformError;
    use std::sync::Mutex;
    let _credential_guard = CREDENTIAL_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    #[derive(Default)]
    struct TestRouter(Mutex<Vec<&'static str>>);
    impl TrafficRouter for TestRouter {
        fn install(&self) -> Result<(), PlatformError> {
            Ok(())
        }
        fn configure_proxy(&self, endpoint: Option<&ProxyEndpoint>) -> Result<(), PlatformError> {
            assert!(endpoint.is_none());
            self.0.lock().unwrap().push("restore");
            Ok(())
        }
        fn set_running(&self, running: bool) -> Result<(), PlatformError> {
            assert!(!running);
            self.0.lock().unwrap().push("stop");
            Ok(())
        }
        fn uninstall(&self) -> Result<(), PlatformError> {
            self.0.lock().unwrap().push("uninstall");
            Ok(())
        }
    }

    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    test.update(|cx| {
        let entity = cx.new(fixture);
        entity.update(cx, |app, cx| {
            let router = Arc::new(TestRouter::default());
            app.router = router.clone();
            let id = format!("test-{}", rand::random::<u64>());
            app.profile_store = ProfileStore::new(std::env::temp_dir().join(format!("{id}.json")));
            app.state.rules.clear();
            app.state.proxies[0].id = id.clone();
            app.open_proxy_editor(Some(id.clone()), cx);
            app.proxy_username = "user".into();
            let reference = platform::credentials::target_for_proxy(&id);
            for password in [" padded ", "   "] {
                app.proxy_password = password.into();
                app.save_proxy(cx);
                let saved = WindowsCredentialProvider.resolve(&reference);
                assert_eq!(saved.unwrap().password, password);
                app.open_proxy_editor(Some(id.clone()), cx);
            }
            app.proxy_username.clear();
            app.proxy_password.clear();
            app.save_proxy(cx);
            let saved = &app.profile_store.load().unwrap().proxies[0];
            assert!(saved.username.is_none() && saved.password_ref.is_none());
            assert!(WindowsCredentialProvider.resolve(&reference).is_none());
            app.state.running = true;
            app.toggle_proxy(id.clone(), cx);
            assert!(!app.profile_store.load().unwrap().running);
            app.toggle_proxy(id.clone(), cx);
            app.state.running = true;
            app.delete_proxy(id, cx);
            assert!(!app.profile_store.load().unwrap().running);
            assert!(app.state.proxies.is_empty());
            assert_eq!(
                *router.0.lock().unwrap(),
                ["restore", "stop", "uninstall"].repeat(2)
            );
            std::fs::remove_file(app.profile_store.path()).unwrap();
        });
    });
}

#[test]
fn username_only_is_rejected_for_protocols_that_require_a_password() {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    test.update(|cx| {
        cx.new(fixture).update(cx, |app, cx| {
            app.profile_store = ProfileStore::new(
                std::env::temp_dir()
                    .join(format!("auth-validation-{}.json", rand::random::<u64>())),
            );
            app.open_proxy_editor(None, cx);
            app.proxy_name = "authenticated".into();
            app.proxy_host = "proxy.example.test".into();
            app.proxy_port = "1080".into();
            app.proxy_protocol = ProxyProtocol::Socks5;
            app.proxy_username = "user".into();
            app.proxy_password.clear();

            app.save_proxy(cx);

            assert_eq!(app.state.proxies.len(), 1);
            assert_eq!(
                app.field_error.as_ref().map(|(field, _)| *field),
                Some(EditField::ProxyPassword)
            );
            let _ = std::fs::remove_file(app.profile_store.path());
        });
    });
}

#[test]
fn startup_clears_stale_running_flag_after_proxy_restore_and_allows_retry_on_error() {
    let mut state = AppState::default();
    state.running = true;
    assert!(reconcile_system_proxy(&mut state, Ok(())).is_none());
    assert!(!state.running);
    let error = platform::PlatformError::Failed("restore failed".into());
    assert!(reconcile_system_proxy(&mut state, Err(error))
        .unwrap()
        .contains("restore failed"));
    assert!(state.running);
}

#[test]
fn deleting_proxy_keeps_node_and_password_when_profile_save_fails() {
    use crate::core::proxy_service::CredentialProvider;
    use platform::credentials::{target_for_proxy, WindowsCredentialProvider};
    let _credential_guard = CREDENTIAL_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    test.update(|cx| {
        cx.new(fixture).update(cx, |app, cx| {
            let id = format!("delete-test-{}", rand::random::<u64>());
            let reference = target_for_proxy(&id);
            app.state.rules.clear();
            app.state.proxies[0].id = id.clone();
            app.state.proxies[0].username = Some("tester".into());
            app.state.proxies[0].password_ref = Some(reference.clone());
            platform::credentials::save(&reference, "tester", "temporary-test").unwrap();
            app.profile_store.save(&app.state).unwrap();
            let blocked = app.profile_store.path().with_extension("json.tmp");
            std::fs::create_dir(&blocked).unwrap();
            app.delete_proxy(id.clone(), cx);
            assert_eq!(app.state.proxies[0].id, id);
            assert_eq!(app.profile_store.load().unwrap().proxies[0].id, id);
            assert!(WindowsCredentialProvider.resolve(&reference).is_some());
            std::fs::remove_dir(blocked).unwrap();
            app.delete_proxy(id, cx);
            assert!(app.profile_store.load().unwrap().proxies.is_empty());
            assert!(WindowsCredentialProvider.resolve(&reference).is_none());
            std::fs::remove_file(app.profile_store.path()).unwrap();
        });
    });
}

#[test]
fn saving_proxy_keeps_profile_and_old_credential_when_profile_write_fails() {
    use crate::core::proxy_service::CredentialProvider;
    use platform::credentials::{target_for_proxy, WindowsCredentialProvider};
    let _credential_guard = CREDENTIAL_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    test.update(|cx| {
        cx.new(fixture).update(cx, |app, cx| {
            let id = format!("save-test-{}", rand::random::<u64>());
            let reference = target_for_proxy(&id);
            app.state.rules.clear();
            app.state.proxies[0].id = id.clone();
            app.state.proxies[0].username = Some("old-user".into());
            app.state.proxies[0].password_ref = Some(reference.clone());
            platform::credentials::save(&reference, "old-user", "old-password").unwrap();
            app.profile_store.save(&app.state).unwrap();
            app.open_proxy_editor(Some(id.clone()), cx);
            app.proxy_username = "new-user".into();
            app.proxy_password = "new-password".into();
            let blocked = app.profile_store.path().with_extension("json.tmp");
            std::fs::create_dir(&blocked).unwrap();

            app.save_proxy(cx);

            assert_eq!(app.state.proxies[0].username.as_deref(), Some("old-user"));
            assert_eq!(
                app.state.proxies[0].password_ref.as_deref(),
                Some(reference.as_str())
            );
            let credential = WindowsCredentialProvider.resolve(&reference).unwrap();
            assert_eq!(credential.username, "old-user");
            assert_eq!(credential.password, "old-password");
            assert!(app.proxy_editor_open);
            std::fs::remove_dir(blocked).unwrap();
            app.save_proxy(cx);
            let saved = app.profile_store.load().unwrap();
            assert_eq!(saved.proxies[0].username.as_deref(), Some("new-user"));
            assert!(saved
                .activity
                .iter()
                .any(|event| event.title == "Proxy saved"));
            platform::credentials::remove(&reference).unwrap();
            std::fs::remove_file(app.profile_store.path()).unwrap();
        });
    });
}

pub(crate) fn fixture(cx: &mut Context<RelayApp>) -> RelayApp {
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
    let path = std::env::temp_dir().join(format!("relay-ui-{}.json", rand::random::<u64>()));
    let mut app = RelayApp::with_sources(
        s,
        ProfileStore::new(path),
        None,
        engine,
        observer::ConnectionObserver::idle(Default::default()),
        net_events::NetEvents::idle(None),
        cx,
    );
    let m = &mut app.monitor;
    m.trace = true;
    m.rates = [20480, 573440];
    m.totals = [372819, 8321092];
    m.counts.processed = 16;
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
            dns: None,
            detail: None,
            executable: None,
            id: i,
            flow: Some(i),
            kind: if i % 4 == 0 {
                connection_view::Kind::Proxy
            } else {
                connection_view::Kind::Direct
            },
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
            closed_at: (i > 11).then_some(now),
            last_event: None,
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
fn custom_dns_survives_switching_modes_and_reloading_settings() {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    test.update(|cx| {
        cx.new(fixture).update(cx, |app, cx| {
            let servers = vec!["192.0.2.53".to_owned(), "2001:db8::53".to_owned()];
            app.state.settings.dns_mode = DnsMode::Custom { servers: servers.clone() };
            app.cycle_dns_mode(cx);
            app.state = app.profile_store.load().unwrap();
            assert!(matches!(app.state.settings.dns_mode, DnsMode::System));
            app.cycle_dns_mode(cx);
            app.state = app.profile_store.load().unwrap();
            assert!(matches!(app.state.settings.dns_mode, DnsMode::Remote));
            app.cycle_dns_mode(cx);
            let saved = app.profile_store.load().unwrap();
            assert!(matches!(saved.settings.dns_mode, DnsMode::Custom { servers: actual } if actual == servers));
            std::fs::remove_file(app.profile_store.path()).unwrap();
        });
    });
}

#[test]
fn udp_binding_fallback_does_not_count_traffic_or_invent_a_peer() {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    test.update(|cx| {
        cx.new(fixture).update(cx, |app, _| {
            app.monitor = Default::default();
            app.network_events = net_events::NetEvents::idle(Some("ETW unavailable".into()));
            app.observer = observer::ConnectionObserver::idle(observer::ConnectionSnapshot {
                rows: vec![observer::ObservedConnection {
                    executable: None,
                    pid: 0,
                    process: "sample.exe".into(),
                    local: "[::]:12345".parse().unwrap(),
                    remote: None,
                    state: "BOUND",
                    ended: false,
                    first_seen: SystemTime::now(),
                    closed_at: None,
                }],
                error: None,
            });
            app.refresh_monitor();
            let m = &app.monitor;
            assert_eq!((m.active, m.counts.processed), (0, 0));
            assert_eq!(m.rows.len(), 1);
            assert_eq!(m.rows[0].protocol, "UDP");
            assert_eq!(m.rows[0].bytes, None);
            assert_eq!(
                app.output_indices().count(),
                0,
                "normal suppresses unconnected bindings"
            );
            assert!(
                app.connection_view().count == 0,
                "Smart should hide unconnected UDP bindings"
            );
            assert!(!m.log.iter().any(|entry| entry.text.contains('→')));
            app.network_events = net_events::NetEvents::idle(None);
            app.refresh_monitor();
            assert!(app.monitor.rows.is_empty());
        });
    });
}

#[test]
fn udp_switch_saves_and_restores_policy_independently_of_the_view() -> anyhow::Result<()> {
    use desktop::Action::{ToggleUdp, Udp};
    use model::UdpPolicy::*;
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(940.), px(610.)), |_, cx| cx.new(fixture))?;
    let entity = window.entity(&test).unwrap();
    test.update_window(window.into(), |_, w, cx| {
        entity.update(cx, |app, cx| {
            let protocol = app.state.settings.layout.connection_view.protocol;
            for mode in [Rules, BlockQuic, BlockMatched] {
                app.execute(Udp(mode), w, cx);
                app.execute(ToggleUdp, w, cx);
                app.state.settings = app.profile_store.load().unwrap().settings;
                assert_eq!(app.state.settings.udp_policy, Direct);
                assert_eq!(app.state.settings.previous_udp_policy, Some(mode));
                app.execute(ToggleUdp, w, cx);
                let saved = app.profile_store.load().unwrap().settings;
                assert_eq!(saved.udp_policy, mode);
                assert_eq!(saved.layout.connection_view.protocol, protocol);
            }
            app.state.settings.udp_policy = Direct;
            app.execute(ToggleUdp, w, cx);
            assert_eq!(app.state.settings.udp_policy, Rules);
            std::fs::remove_file(app.profile_store.path()).unwrap();
        });
    })?;
    Ok(())
}

#[test]
fn profile_menu_saves_the_unknown_domain_guard() -> anyhow::Result<()> {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(1180.), px(760.)), |_, cx| cx.new(fixture))?;
    let entity = window.entity(&test).unwrap();
    test.update_window(window.into(), |_, w, cx| {
        entity.update(cx, |app, cx| {
            for expected in [true, false] {
                app.execute(desktop::Action::StrictDomains, w, cx);
                assert_eq!(
                    app.profile_store.load().unwrap().settings.strict_domains,
                    expected
                );
            }
            std::fs::remove_file(app.profile_store.path()).unwrap();
        });
    })?;
    Ok(())
}

#[test]
fn routed_filter_keeps_observed_connection_counts_and_log_stable() {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    test.update(|cx| {
        cx.new(fixture).update(cx, |app, _| {
            app.monitor = Default::default();
            app.observer = observer::ConnectionObserver::idle(observer::ConnectionSnapshot {
                rows: vec![observer::ObservedConnection {
                    executable: None,
                    pid: 0,
                    process: "sample.exe".into(),
                    local: "127.0.0.1:12345".parse().unwrap(),
                    remote: Some("192.0.2.1:443".parse().unwrap()),
                    state: "ESTABLISHED",
                    ended: false,
                    first_seen: SystemTime::now(),
                    closed_at: None,
                }],
                error: None,
            });
            app.state.settings.layout.connection_view.mode = model::ConnectionMode::Routed;
            app.refresh_monitor();
            let log = app.monitor.log.clone();
            assert!(!log.is_empty());
            for hidden in [false, true, false] {
                app.state.settings.layout.connection_view.mode = if hidden {
                    model::ConnectionMode::Routed
                } else {
                    model::ConnectionMode::All
                };
                app.refresh_monitor();
                assert_eq!(app.connection_view().count, usize::from(!hidden));
                assert_eq!(app.monitor.rows.len(), 1);
                assert_eq!(app.monitor.active, 1);
                assert_eq!(app.monitor.counts.processed, 1);
                assert_eq!(app.monitor.log, log);
            }
        });
    });
}

#[test]
fn filtered_keyboard_navigation_and_commands_use_visible_rows() -> anyhow::Result<()> {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(1180.), px(760.)), |_, cx| cx.new(fixture))?;
    let entity = window.entity(&test).unwrap();
    test.update_window(window.into(), |_, w, cx| {
        entity.update(cx, |app, cx| {
            app.monitor.selected = Some(0);
            app.mutate_field(EditField::ConnectionFilter, |s| *s = "BROWSER.exe".into());
            assert!(app.desktop_key("down", false, w, cx));
            assert_eq!(app.monitor.selected, Some(4));
            assert!(app.desktop_key("up", false, w, cx));
            assert_eq!(app.monitor.selected, Some(0));
            app.active_field = Some(EditField::ConnectionFilter);
            assert!(!app.desktop_key("delete", false, w, cx));
            app.mutate_field(EditField::ConnectionFilter, |s| *s = "absent".into());
            assert_eq!(app.monitor.selected, None);
            // A stale selection cannot become the target of a menu action.
            app.monitor.selected = Some(0);
            app.execute(desktop::Action::MakeRule, w, cx);
            assert!(!app.rule_editor_open);
            app.active_field = None;
            assert!(!app.desktop_key("delete", false, w, cx));
            assert!(app.desktop_key("down", false, w, cx));
            assert_eq!(app.monitor.selected, None);
        })
    })?;
    Ok(())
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
    // Clicking an already expanded menu keeps it open on both sides of the caption.
    assert_eq!(
        input(&mut test, 875., 18., left, 20)?,
        Some(Menu::Appearance)
    );
    save(&mut test, "Light-theme-menu")?;
    assert_eq!(
        input(&mut test, 975., 18., None, 10)?,
        Some(Menu::Languages)
    );
    assert_eq!(
        input(&mut test, 975., 18., left, 20)?,
        Some(Menu::Languages)
    );
    save(&mut test, "Light-language-menu")?;
    assert_eq!(input(&mut test, 975., 72., left, 20)?, None);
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
    assert_eq!(input(&mut test, 875., 95., left, 20)?, None);
    assert_eq!(
        test.update(|cx| entity.read(cx).state.settings.theme),
        ThemeMode::Dark
    );
    save(&mut test, "Dark-english")?;
    assert_eq!(
        input(&mut test, 975., 18., left, 20)?,
        Some(Menu::Languages)
    );
    assert_eq!(input(&mut test, 975., 49., left, 20)?, None);
    assert_eq!(
        test.update(|cx| entity.read(cx).state.settings.locale),
        Locale::ZhCn
    );
    assert_eq!(
        input(&mut test, 875., 18., left, 20)?,
        Some(Menu::Appearance)
    );
    assert_eq!(input(&mut test, 875., 72., left, 20)?, None);
    assert_eq!(
        test.update(|cx| entity.read(cx).state.settings.theme),
        ThemeMode::Light
    );
    assert_eq!(titlebar::TITLE, "RelayN");
    assert_eq!(input(&mut test, 118., 17., None, 80)?, None);
    assert_eq!(input(&mut test, 181., 17., None, 210)?, Some(Menu::Profile));
    assert_eq!(
        test.update(|cx| entity.read(cx).desk.menu.unwrap().1),
        point(px(143.), px(34.))
    );
    assert_eq!(input(&mut test, 181., 17., left, 20)?, Some(Menu::Profile));
    assert_eq!(input(&mut test, 244., 17., None, 1)?, Some(Menu::Log));
    assert_eq!(input(&mut test, 250., 50., None, 320)?, Some(Menu::Log));
    assert_eq!(input(&mut test, 600., 380., None, 320)?, None);
    for (x, menu) in [(118., Menu::File), (294., Menu::View), (344., Menu::Help)] {
        assert_eq!(input(&mut test, x, 17., left, 20)?, Some(menu));
        assert_eq!(input(&mut test, 550., 17., None, 320)?, None);
    }
    let content_input = |test: &mut HeadlessAppContext, x, y: f32, button, ms| {
        input(test, x, y + titlebar::HEIGHT, button, ms)
    };
    assert_eq!(content_input(&mut test, 32., 21., None, 10)?, None);
    let before = test.capture_screenshot(handle)?;
    assert_eq!(content_input(&mut test, 32., 21., None, 850)?, None);
    let after = test.capture_screenshot(handle)?;
    assert!(
        before.as_bytes() != after.as_bytes(),
        "tooltip should appear"
    );
    save(&mut test, "Light-tooltip")?;
    let right = Some(MouseButton::Right);
    assert_eq!(
        content_input(&mut test, 480., 12., right, 20)?,
        Some(Menu::Quick)
    );
    save(&mut test, "Light-quick")?;
    assert_eq!(
        content_input(&mut test, 713., 54., Some(MouseButton::Left), 20)?,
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
        content_input(&mut test, 158., 164., right, 20)?,
        Some(Menu::Connection)
    );
    save(&mut test, "Dark-connection")?;
    assert_eq!(
        content_input(&mut test, 900., 640., right, 20)?,
        Some(Menu::Output)
    );
    save(&mut test, "Dark-output")?;
    assert_eq!(input(&mut test, 118., 17., None, 280)?, Some(Menu::Output));
    assert_eq!(
        content_input(&mut test, 480., 12., right, 20)?,
        Some(Menu::Quick)
    );
    assert_eq!(
        content_input(&mut test, 540., 109., Some(MouseButton::Left), 20)?,
        None
    );
    assert!(!test.update(|cx| entity
        .read(cx)
        .profile_store
        .load()
        .unwrap()
        .settings
        .minimize_to_tray));
    assert_eq!(
        content_input(&mut test, 480., 12., right, 20)?,
        Some(Menu::Quick)
    );
    assert_eq!(
        content_input(&mut test, 540., 132., Some(MouseButton::Left), 20)?,
        None
    );
    assert!(test.update(|cx| entity
        .read(cx)
        .profile_store
        .load()
        .unwrap()
        .settings
        .close_to_tray));
    test.update(|cx| entity.update(cx, |app, cx| app.open_panel(Panel::Settings, cx)));
    draw(&mut test)?;
    assert_eq!(input(&mut test, 181., 17., left, 280)?, None);
    assert!(test.update(|cx| entity.read(cx).panel == Panel::Settings));
    test.update(|cx| {
        let _ = std::fs::remove_file(entity.read(cx).profile_store.path());
    });
    test.update_window(handle, |_, w, _| w.remove_window())?;
    Ok(())
}

#[test]
fn rounded_panels_and_hovered_dialog_keep_their_corners_clear() -> anyhow::Result<()> {
    use gpui::{point, MouseMoveEvent, PlatformInput};
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let mut leaks = Vec::new();
    for mode in [ThemeMode::Light, ThemeMode::Dark] {
        let window = test.open_window(size(px(1180.), px(760.)), |w, cx| {
            cx.new(|cx| {
                let mut app = fixture(cx);
                app.state.settings.locale = Locale::ZhCn;
                app.state.settings.theme = mode;
                app.apply_appearance(w);
                app
            })
        })?;
        let entity = window.entity(&test).unwrap();
        let handle = window.into();
        for scale in [1.0, 1.5] {
            test.simulate_window_scale_factor_change(handle, scale);
            for panel in [Panel::Connections, Panel::Settings] {
                test.update(|cx| entity.update(cx, |app, cx| app.open_panel(panel, cx)));
                test.update_window(handle, |_, w, cx| {
                    w.refresh();
                    w.draw(cx).clear(cx);
                    let position = if panel == Panel::Settings {
                        point(px(958.), px(80.))
                    } else {
                        point(px(400.), px(15.))
                    };
                    w.dispatch_event(
                        PlatformInput::MouseMove(MouseMoveEvent {
                            position,
                            ..Default::default()
                        }),
                        cx,
                    );
                })?;
                test.run_until_parked();
                test.update_window(handle, |_, w, cx| {
                    w.refresh();
                    w.draw(cx).clear(cx);
                })?;
                let shot = test.capture_screenshot(handle)?;
                let device = |n: usize| (n as f32 * scale).round() as usize;
                let (width, height) = (device(1180), device(760));
                assert_eq!(shot.pixels().len(), width * height);
                if let Some(dir) = std::env::var_os("RELAY_TEST_FRAMES") {
                    std::fs::create_dir_all(&dir)?;
                    std::fs::write(
                        PathBuf::from(dir)
                            .join(format!("{width}x{height}-{mode:?}-corners-{panel:?}.bgra")),
                        shot.as_bytes(),
                    )?;
                }
                let pixel = |x, y| shot.pixels()[device(y) * width + device(x)];
                // Sample one device pixel inside the box. Scale the edges before
                // applying the inset so 150% rounding doesn't land on the stroke.
                if panel == Panel::Connections {
                    // The traffic and statistics panes share the height with a 5 px gap.
                    let stats_top = (((80. + 552. + 5.) / 2.) * scale).round() as usize;
                    for (x, y) in [
                        (device(5) + 1, device(80) + 1),
                        (device(910) - 2, device(80) + 1),
                        (device(915) + 1, device(80) + 1),
                        (device(1175) - 2, device(80) + 1),
                        (device(915) + 1, stats_top + 1),
                        (device(5) + 1, device(557) + 1),
                        (device(5) + 1, device(552) - 2),
                        (device(915) + 1, device(552) - 2),
                    ] {
                        let p = shot.pixels()[y * width + x];
                        if p != pixel(2, 78) {
                            leaks.push((mode, scale, x, y, p));
                        }
                    }
                } else {
                    let [b, _, r, _] = pixel(958, 80);
                    assert!(r.saturating_sub(b) > 60, "close button must be hovered");
                    // Text metrics affect the dialog height at fractional scales.
                    let top = (device(60)..device(75))
                        .find(|&y| {
                            shot.pixels()[y * width + device(223)][1].abs_diff(pixel(223, 60)[1])
                                > 20
                        })
                        .expect("settings top edge");
                    for x in [191, 988] {
                        let p = shot.pixels()[(top + 1) * width + device(x)];
                        // The scrim behind the two corners is shaded by the same soft shadow.
                        if p.iter().zip(pixel(x, 60)).any(|(a, b)| a.abs_diff(b) > 4) {
                            leaks.push((mode, scale, x, top + 1, p));
                        }
                    }
                }
            }
        }
        test.update_window(handle, |_, w, _| w.remove_window())?;
    }
    assert!(leaks.is_empty(), "paint outside rounded borders: {leaks:?}");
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
            ("udp-off", Panel::Connections),
            ("grouped", Panel::Connections),
            ("menu", Panel::Connections),
            ("proxies", Panel::Proxies),
            ("proxy-edit", Panel::Proxies),
            ("rules", Panel::Rules),
            ("rule-edit", Panel::Rules),
            ("default", Panel::Rules),
            ("dns", Panel::Dns),
            ("chain", Panel::Chains),
            ("settings", Panel::Settings),
            ("connection-settings", Panel::ConnectionSettings),
            ("history", Panel::Logs),
            ("tunnel", Panel::Tunnel),
            ("about", Panel::About),
        ] {
            test.update(|cx| {
                entity.update(cx, |a, cx| {
                    a.open_panel(panel, cx);
                    a.state.settings.set_udp_policy(if label == "udp-off" {
                        model::UdpPolicy::Direct
                    } else {
                        model::UdpPolicy::Rules
                    });
                    a.state.settings.layout.connection_view.grouped = label == "grouped";
                    if label == "grouped" {
                        a.monitor.filters.collapsed.insert("browser.exe".into());
                        a.state.settings.layout.connection_view.kind =
                            Some(connection_view::Kind::Proxy);
                    } else {
                        a.monitor.filters = Default::default();
                        a.state.settings.layout.connection_view.kind = None;
                    }
                    match label {
                        "about" => {
                            let path = a
                                .profile_store
                                .path()
                                .with_extension("")
                                .join("default.json");
                            a.profile_store = ProfileStore::new(path);
                        }
                        "menu" => {
                            a.desk.menu = Some((
                                desktop::Menu::Profile,
                                gpui::point(px(143.), px(titlebar::HEIGHT)),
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

#[test]
fn filter_pickers_restore_saved_choices_including_all_protocols() -> anyhow::Result<()> {
    use connection_view::{Kind, Status};
    use desktop::{Action::*, Menu::*};
    use model::{ConnectionMode as Mode, ConnectionProtocol as Proto};
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(940.), px(610.)), |_, cx| cx.new(fixture))?;
    let entity = window.entity(&test).unwrap();
    test.update_window(window.into(), |_, w, cx| {
        entity.update(cx, |a, cx| {
            let selected = |app: &RelayApp| {
                [ModePicker, ProtocolPicker, KindPicker, StatusPicker].map(|menu| {
                    app.filter_entries(menu)
                        .into_iter()
                        .find(|item| item.2)
                        .unwrap()
                        .1
                })
            };
            let defaults = [
                SetMode(Mode::Smart),
                Protocol(Proto::Tcp),
                Decision(None),
                ShowStatus(Status::Recent),
            ];
            assert_eq!(selected(a), defaults);
            let reload = |app: &mut RelayApp| {
                app.state = app.profile_store.load().unwrap();
                app.monitor.filters = Default::default();
            };
            a.execute(Decision(Some(Kind::Proxy)), w, cx);
            reload(a);
            assert_eq!(
                selected(a),
                [
                    defaults[0],
                    defaults[1],
                    Decision(Some(Kind::Proxy)),
                    defaults[3]
                ]
            );
            assert_eq!(a.connection_view().count, 4);
            for action in [
                Protocol(Proto::Udp),
                SetMode(Mode::Routed),
                Decision(Some(Kind::Interrupted)),
                ShowStatus(Status::Closed),
                Protocol(Proto::All),
                Decision(None),
                ShowStatus(Status::Active),
                ClearFilters,
                Decision(Some(Kind::Observed)),
                ShowStatus(Status::Recent),
                RevealAll,
                ResetLayout,
            ] {
                a.execute(action, w, cx);
                let before = selected(a);
                reload(a);
                assert_eq!(selected(a), before, "after {action:?}");
            }
            assert_eq!(selected(a), defaults);
            std::fs::remove_file(a.profile_store.path()).unwrap();
        })
    })?;
    Ok(())
}

#[test]
fn connection_commands_preserve_pause_and_save_preferences() -> anyhow::Result<()> {
    use desktop::Action::*;
    use model::ConnectionMode;
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(940.), px(610.)), |_, cx| cx.new(fixture))?;
    let entity = window.entity(&test).unwrap();
    test.update_window(window.into(), |_, w, cx| {
        entity.update(cx, |a, cx| {
            a.monitor.paused = true;
            a.monitor.selected = Some(0);
            a.execute(OnlyProcess, w, cx);
            assert_eq!(a.connection_view().count, 1);
            a.execute(ClearFilters, w, cx);
            assert_eq!(a.connection_view().count, 16);
            a.execute(OnlyHost, w, cx);
            assert_eq!(a.connection_view().count, 1);
            a.execute(Protocol(model::ConnectionProtocol::Udp), w, cx);
            assert_eq!(a.monitor.selected, None);
            a.execute(RevealAll, w, cx);
            assert_eq!(a.connection_view().count, 16);
            a.execute(GroupProcesses, w, cx);
            assert_eq!(a.connection_view().items.len(), 20);
            a.execute(SetMode(ConnectionMode::Routed), w, cx);
            a.open_panel(Panel::ConnectionSettings, cx);
            a.desk.retention[0] = "-1".into();
            a.save_connection_settings(cx);
            assert_eq!(a.panel, Panel::ConnectionSettings);
            a.desk.retention[0] = "9".into();
            a.desk.display.exclude_hosts = "10.0.0.0/33".into();
            a.save_connection_settings(cx);
            assert_eq!(a.panel, Panel::ConnectionSettings);
            a.desk.display.exclude_hosts = "10.0.0.0/8".into();
            a.save_connection_settings(cx);
            assert_eq!(a.panel, Panel::Connections);
            let p = a
                .profile_store
                .load()
                .unwrap()
                .settings
                .layout
                .connection_view;
            assert!(p.grouped && a.monitor.paused);
            assert_eq!(p.mode, ConnectionMode::Routed);
            assert_eq!(p.closed_secs, 9);
            assert_eq!(p.exclude_hosts, "10.0.0.0/8");
            std::fs::remove_file(a.profile_store.path()).unwrap();
        })
    })?;
    Ok(())
}

#[test]
fn recent_failures_show_short_labels_and_hover_details() -> anyhow::Result<()> {
    use connection_view::Kind;
    use gpui::{point, MouseMoveEvent, PlatformInput};
    use rule_engine::{EndReason, Failure};
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(1180.), px(760.)), |w, cx| {
        cx.new(|cx| {
            let mut app = fixture(cx);
            let settings = &mut app.state.settings;
            settings.theme = ThemeMode::Dark;
            settings.locale = Locale::ZhCn;
            settings.layout.statistics = false;
            settings.layout.traffic = false;
            app.apply_appearance(w);
            let m = &mut app.monitor;
            let timeout = std::io::Error::from_raw_os_error(10060).to_string();
            let mut sample = m.rows[0].clone();
            sample.closed_at = m.now;
            sample.kind = Kind::Failed;
            sample.decision = "Default : 直连".into();
            sample.bytes = Some([0, 0]);
            m.rows.clear();
            m.log.clear();
            for id in 1..=15 {
                let mut row = sample.clone();
                row.id = id;
                let reason = match id {
                    9 => {
                        row.pid = None;
                        row.process.clear();
                        row.normalize_process(true);
                        row.target = "[fe80::2%15]:53".into();
                        row.destination = row.target.parse().unwrap();
                        EndReason::Failure(Failure::ConnectTimeout, timeout.clone())
                    }
                    10 => {
                        row.bytes = Some([3400, 8192]);
                        EndReason::Failure(
                            Failure::TransferTimeout,
                            "TCP transfer: timed out".into(),
                        )
                    }
                    11 => {
                        row.kind = Kind::Direct;
                        row.bytes = Some([4900, 9984]);
                        EndReason::Idle
                    }
                    12 | 13 => {
                        row.target = "223.5.5.5:53".into();
                        row.destination = row.target.parse().unwrap();
                        row.bytes = Some([41, 0]);
                        EndReason::Failure(Failure::Reset, "TCP transfer: os error 10054".into())
                    }
                    14 | 15 => {
                        row.kind = Kind::Interrupted;
                        row.bytes = Some([1700, 2000]);
                        if id == 14 {
                            EndReason::Interrupted(
                                rule_engine::Interruption::Reset,
                                "TCP transfer: os error 10054".into(),
                            )
                        } else {
                            EndReason::Interrupted(
                                rule_engine::Interruption::ClientClosed,
                                "TCP transfer: TCP connection closed".into(),
                            )
                        }
                    }
                    _ => EndReason::Failure(Failure::ConnectTimeout, timeout.clone()),
                };
                let (label, detail) =
                    monitor::end_status(&reason, true, row.destination.port() == 53);
                row.state = label.into();
                row.detail = detail;
                if matches!(id, 12 | 13) {
                    let sent = std::time::Instant::now();
                    row.tcp_diagnostics(
                        Some(traffic::DnsQuery {
                            label: "AAAA dns.example.org".into(),
                            pending: 1,
                            sent: Some(sent),
                        }),
                        Some(traffic::IoFailure {
                            upstream: id == 12,
                            operation: traffic::Operation::Read,
                            at: sent + Duration::from_millis(46),
                        }),
                        Some(&reason),
                        true,
                    );
                }
                if id >= 14 {
                    row.tcp_diagnostics(
                        None,
                        Some(traffic::IoFailure {
                            upstream: id == 14,
                            operation: if id == 14 {
                                traffic::Operation::Read
                            } else {
                                traffic::Operation::Write
                            },
                            at: std::time::Instant::now(),
                        }),
                        Some(&reason),
                        true,
                    );
                }
                m.record_connection(m.now.unwrap(), &row);
                m.rows.push(row);
            }
            assert_eq!(app.connection_view().repeats.get(&0), Some(&8));
            assert_eq!(app.connection_view().indices().count(), 8);
            assert_eq!(app.output_indices().count(), 15);
            assert_eq!(app.monitor.rows[13].state, "连接中断");
            assert_eq!(app.monitor.rows[14].state, "客户端连接已关闭");
            assert!(app.monitor.rows[13]
                .detail
                .as_ref()
                .unwrap()
                .contains("上游侧 · 读取"));
            assert!(app.monitor.rows[14]
                .detail
                .as_ref()
                .unwrap()
                .contains("客户端侧 · 写入"));
            assert_eq!(app.monitor.rows[8].state, "DNS 连接超时");
            assert_eq!(app.monitor.rows[9].state, "传输超时");
            assert_eq!(app.monitor.rows[10].state, "空闲关闭");
            app.monitor.selected = Some(2);
            assert!(app.visible_selection().is_none());
            app
        })
    })?;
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
    draw(&mut test)?;
    test.update_window(handle, |_, w, cx| {
        w.dispatch_event(
            PlatformInput::MouseMove(MouseMoveEvent {
                position: point(px(555.), px(271.)),
                ..Default::default()
            }),
            cx,
        );
    })?;
    draw(&mut test)?;
    let before = test.capture_screenshot(handle)?;
    test.advance_clock(Duration::from_millis(850));
    test.run_until_parked();
    draw(&mut test)?;
    let after = test.capture_screenshot(handle)?;
    if let Some(dir) = std::env::var_os("RELAY_TEST_FRAMES") {
        std::fs::create_dir_all(&dir)?;
        for (name, image) in [("recent", &before), ("hover", &after)] {
            std::fs::write(
                PathBuf::from(&dir).join(format!("{name}.bgra")),
                image.as_bytes(),
            )?;
        }
    }
    assert!(
        before.as_bytes() != after.as_bytes(),
        "TCP DNS error tooltip missing"
    );
    test.update_window(handle, |_, w, _| w.remove_window())?;
    Ok(())
}

#[test]
fn output_noise_and_linked_history_use_connection_metadata() -> anyhow::Result<()> {
    use connection_view::{Kind, Status};
    use desktop::Action::*;
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(940.), px(610.)), |_, cx| cx.new(fixture))?;
    let entity = window.entity(&test).unwrap();
    test.update_window(window.into(), |_, w, cx| {
        entity.update(cx, |a, cx| {
            let now = SystemTime::now();
            a.monitor = Default::default();
            a.observer = observer::ConnectionObserver::idle(observer::ConnectionSnapshot {
                rows: ["[fe80::1]:49329", "198.18.0.1:49327", "203.0.113.1:443"]
                    .into_iter()
                    .enumerate()
                    .map(|(i, addr)| observer::ObservedConnection {
                        executable: None,
                        pid: 100 + i as u32,
                        process: "chrome.exe".into(),
                        local: "192.0.2.1:51512".parse().unwrap(),
                        remote: Some(addr.parse().unwrap()),
                        state: "ESTABLISHED",
                        ended: false,
                        first_seen: now,
                        closed_at: None,
                    })
                    .collect(),
                error: None,
            });
            a.refresh_monitor();
            assert_eq!(
                a.output_indices().count(),
                1,
                "normal hides local and adapter traffic"
            );
            a.state.settings.layout.connection_view.exclude_processes = "chrome*".into();
            assert_eq!(a.output_indices().count(), 0);
            a.execute(Level(2), w, cx);
            assert_eq!(a.output_indices().count(), 3);
            a.execute(Level(3), w, cx);
            assert_eq!(a.output_indices().count(), 6);
            a.execute(Level(1), w, cx);
            a.state
                .settings
                .layout
                .connection_view
                .exclude_processes
                .clear();
            a.state.settings.layout.connection_view.protocol = model::ConnectionProtocol::Udp;
            assert_eq!(a.output_indices().count(), 1);
            a.execute(FollowConnections, w, cx);
            assert!(
                a.profile_store
                    .load()
                    .unwrap()
                    .settings
                    .layout
                    .follow_connections
            );
            assert_eq!(a.output_indices().count(), 0);
            a.state.settings.layout.connection_view.protocol = model::ConnectionProtocol::Tcp;
            a.monitor.filters.process = Some(("chrome.exe".into(), Some(102)));
            a.monitor.filters.host = Some("203.0.113.1".into());
            a.state.settings.layout.connection_view.kind = Some(Kind::Observed);
            a.connection_filter = "CHROME".into();
            let mut row = a
                .monitor
                .rows
                .iter()
                .find(|r| r.pid == Some(102))
                .unwrap()
                .clone();
            row.closed_at = Some(now);
            a.monitor.record_connection(now, &row);
            a.monitor.rows.clear();
            a.monitor.now = Some(now + Duration::from_secs(300));
            assert_eq!(a.output_indices().count(), 2);
            a.state.settings.layout.connection_view.status = Status::Closed;
            assert_eq!(a.output_indices().count(), 1);
            a.state.settings.layout.connection_view.status = Status::Active;
            assert_eq!(a.output_indices().count(), 1);
            a.connection_filter = "missing".into();
            assert_eq!(a.output_indices().count(), 0);
            a.monitor.push(now, 0, "engine unavailable".into());
            assert_eq!(a.output_indices().count(), 1);
            a.execute(ClearFilters, w, cx);
            for kind in [Kind::Failed, Kind::Blocked, Kind::Interrupted] {
                row.kind = kind;
                a.monitor.record_connection(now, &row);
            }
            a.execute(Level(0), w, cx);
            assert_eq!(a.output_indices().count(), 3);
            a.log_filter = "UNAVAILABLE".into();
            assert_eq!(a.output_indices().count(), 1);
            a.execute(ClearLog, w, cx);
            assert_eq!(a.output_indices().count(), 0);
            std::fs::remove_file(a.profile_store.path()).unwrap();
        })
    })?;
    Ok(())
}

#[test]
fn connection_icons_follow_executable_in_rows_and_collapsed_groups() -> anyhow::Result<()> {
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(1180.), px(760.)), |_, cx| cx.new(fixture))?;
    let entity = window.entity(&test).unwrap();
    let handle = window.into();
    test.simulate_window_scale_factor_change(handle, 1.);
    let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
    let paths = [
        "explorer.exe",
        "System32/cmd.exe",
        "System32/taskmgr.exe",
        "System32/notepad.exe",
    ]
    .map(|name| {
        root.join(name.replace('/', "\\"))
            .to_string_lossy()
            .into_owned()
    });
    test.update(|cx| {
        entity.update(cx, |a, cx| {
            for (i, r) in a.monitor.rows.iter_mut().enumerate() {
                let path = &paths[i % 4];
                r.executable = Some(Arc::from(path.as_str()));
                r.process = std::path::Path::new(path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
            }
            cx.notify();
        })
    });
    for (label, grouped, large) in [("normal", false, false), ("grouped", true, true)] {
        test.update(|cx| {
            entity.update(cx, |a, cx| {
                a.state.settings.layout.large = large;
                a.state.settings.layout.connection_view.grouped = grouped;
                if grouped {
                    a.monitor.filters.collapsed.insert("explorer.exe".into());
                }
                cx.notify();
            })
        });
        for _ in 0..2 {
            test.update_window(handle, |_, w, cx| {
                w.refresh();
                w.draw(cx).clear(cx);
            })?;
            test.run_until_parked();
        }
        let start = std::time::Instant::now();
        loop {
            let ready = test.update(|cx| {
                entity.update(cx, |a, cx| {
                    a.app_icons.poll(cx);
                    a.app_icons
                        .get(a.monitor.rows[0].executable.as_ref())
                        .is_some()
                })
            });
            if ready {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "visible row did not load icon"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        test.update_window(handle, |_, w, cx| {
            w.refresh();
            w.draw(cx).clear(cx);
        })?;
        let shot = test.capture_screenshot(handle)?;
        if let Some(dir) = std::env::var_os("RELAY_TEST_FRAMES") {
            std::fs::create_dir_all(&dir)?;
            std::fs::write(
                PathBuf::from(dir).join(format!("icons-{label}.bgra")),
                shot.as_bytes(),
            )?;
        }
        let x = if grouped { 58 } else { 42 };
        let y = if grouped { 168 } else { 166 };
        let colored = (y..y + if large { 24 } else { 16 })
            .flat_map(|j| (x..x + if large { 24 } else { 16 }).map(move |i| j * 1180 + i))
            .filter(|&i| {
                let c = shot.pixels()[i];
                c[2].abs_diff(c[0]) > 45 || c[1].abs_diff(c[0]) > 45
            })
            .count();
        assert!(
            colored > 18,
            "expected a full-color explorer icon in {label}, found {colored} pixels"
        );
    }
    Ok(())
}

#[test]
fn desktop_column_drag_and_scrollbars() -> anyhow::Result<()> {
    use gpui::{point, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PlatformInput};
    let mut test = HeadlessAppContext::with_platform(
        gpui_platform::current_text_system(),
        Arc::new(()),
        gpui_platform::current_headless_renderer,
    );
    let window = test.open_window(size(px(1180.), px(760.)), |_, cx| {
        cx.new(|cx| {
            let mut a = fixture(cx);
            for i in 16..160 {
                let mut row = a.monitor.rows[i % 12].clone();
                row.id = i as u64;
                a.monitor.rows.push(row);
                a.monitor
                    .push(SystemTime::now(), 1, format!("scroll line {i}"));
            }
            a
        })
    })?;
    let handle = window.into();
    let entity = window.entity(&test).unwrap();
    test.simulate_window_scale_factor_change(handle, 1.);
    let draw = |test: &mut HeadlessAppContext| -> anyhow::Result<()> {
        test.update_window(handle, |_, w, cx| {
            w.refresh();
            w.draw(cx).clear(cx);
        })?;
        test.run_until_parked();
        Ok(())
    };
    let drag =
        |test: &mut HeadlessAppContext, x: f32, y: f32, dx: f32, dy: f32| -> anyhow::Result<()> {
            let button = MouseButton::Left;
            let start = point(px(x), px(y));
            let end = point(px(x + dx), px(y + dy));
            for ev in [
                PlatformInput::MouseMove(MouseMoveEvent {
                    position: start,
                    ..Default::default()
                }),
                PlatformInput::MouseDown(MouseDownEvent {
                    position: start,
                    button,
                    click_count: 1,
                    ..Default::default()
                }),
                PlatformInput::MouseMove(MouseMoveEvent {
                    position: end,
                    pressed_button: Some(button),
                    ..Default::default()
                }),
                PlatformInput::MouseUp(MouseUpEvent {
                    position: end,
                    button,
                    click_count: 1,
                    ..Default::default()
                }),
            ] {
                test.update_window(handle, |_, w, cx| {
                    w.dispatch_event(ev, cx);
                })?;
                draw(test)?;
            }
            Ok(())
        };
    draw(&mut test)?;
    draw(&mut test)?;
    let output_y = |t: &mut HeadlessAppContext| {
        t.update(|cx| {
            f32::from(
                entity
                    .read(cx)
                    .monitor
                    .scroll
                    .0
                    .borrow()
                    .base_handle
                    .offset()
                    .y,
            )
        })
    };
    let end = output_y(&mut test);
    assert!(end < -500., "log starts at bottom {end}");
    drag(&mut test, 1168., 715., 0., -45.)?;
    let previous = output_y(&mut test);
    assert!(
        previous > end + 100.,
        "output thumb did not move {previous}, {end}"
    );
    test.update(|cx| {
        entity.update(cx, |a, cx| {
            a.monitor.push(SystemTime::now(), 1, "another line".into());
            cx.notify();
        })
    });
    draw(&mut test)?;
    assert!(
        (output_y(&mut test) - previous).abs() < 1.,
        "reading older logs must not jump"
    );
    drag(&mut test, 903., 176., 0., 190.)?;
    assert!(
        test.update(|cx| entity
            .read(cx)
            .monitor
            .connections_scroll
            .0
            .borrow()
            .base_handle
            .offset()
            .y)
            < px(-300.),
        "connection thumb did not scroll"
    );
    assert!((output_y(&mut test) - previous).abs() < 1.);
    drag(&mut test, 209., 149., 44., 0.)?;
    test.update(|cx| {
        let a = entity.read(cx);
        let widths = a.state.settings.layout.connection_columns;
        assert!(
            widths[0] > 0.24 && widths[1] < 0.195,
            "divider drag {widths:?}"
        );
        assert_eq!(a.monitor.sort, None);
        assert_eq!(
            a.profile_store
                .load()
                .unwrap()
                .settings
                .layout
                .connection_columns,
            widths
        );
    });
    drag(&mut test, 117., 149., 0., 0.)?;
    assert_eq!(test.update(|cx| entity.read(cx).monitor.sort), Some(0));
    drag(&mut test, 1168., 726., 0., 0.)?;
    assert!(
        test.update(|cx| entity
            .read(cx)
            .monitor
            .scroll
            .is_scrolled_to_end()
            .unwrap_or(false)),
        "track at bottom"
    );
    test.update(|cx| {
        entity.update(cx, |a, cx| {
            a.monitor.push(SystemTime::now(), 1, "newest".into());
            cx.notify();
        })
    });
    draw(&mut test)?;
    assert!(
        test.update(|cx| entity
            .read(cx)
            .monitor
            .scroll
            .is_scrolled_to_end()
            .unwrap_or(false)),
        "follow at bottom"
    );
    let _ = std::fs::remove_file(test.update(|cx| entity.read(cx).profile_store.path().to_owned()));
    if let Some(dir) = std::env::var_os("RELAY_TEST_FRAMES") {
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            PathBuf::from(dir).join("scrollbars.bgra"),
            test.capture_screenshot(handle)?.as_bytes(),
        )?;
    }
    Ok(())
}
