use crate::model::Locale;

pub fn label<'a>(locale: Locale, key: &'a str) -> &'a str {
    match (locale, key) {
        (Locale::ZhCn, "connections") => "连接",
        (Locale::En, "connections") => "Connections",
        (Locale::ZhCn, "overview") => "总览",
        (Locale::En, "overview") => "Overview",
        (Locale::ZhCn, "proxies") => "代理服务器",
        (Locale::En, "proxies") => "Proxy Servers",
        (Locale::ZhCn, "rules") => "代理规则",
        (Locale::En, "rules") => "Proxification Rules",
        (Locale::ZhCn, "logs") => "日志",
        (Locale::En, "logs") => "Logs",
        (Locale::ZhCn, "tunnel") => "隧道",
        (Locale::En, "tunnel") => "Tunnel",
        (Locale::ZhCn, "settings") => "设置",
        (Locale::En, "settings") => "Settings",
        (Locale::ZhCn, "running") => "运行中",
        (Locale::En, "running") => "Running",
        (Locale::ZhCn, "system_proxy") => "系统代理",
        (Locale::En, "system_proxy") => "System Proxy",
        _ => key,
    }
}
