//! Alderson detection hot path: decoders, built-in/Wazuh rules and IoCs.
//!
//! Protocol: one JSON line with the rule bundle at startup, then one JSON line
//! per request {"agent_id":..,"events":[..]} and one JSON line back
//! {"results": [[alert,..] per event]}. A persistent process per Python
//! detection worker avoids spawn and rule-compile cost per batch.

use fancy_regex::Regex as SlowRegex;
use regex::Regex as FastRegex;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, Write};

#[derive(Deserialize)]
struct Bundle {
    decoders: Vec<DecoderDef>,
    builtin: Vec<BuiltinDef>,
    wazuh: Vec<WazuhDef>,
    product_programs: HashMap<String, Vec<String>>,
    iocs: IocsDef,
}

#[derive(Deserialize)]
struct DecoderDef {
    name: String,
    programs: Vec<String>,
    regex: String,
}

#[derive(Deserialize)]
struct RuleMatch {
    #[serde(default)]
    equals: HashMap<String, String>,
    #[serde(default)]
    #[serde(rename = "in")]
    in_: HashMap<String, Vec<String>>,
    #[serde(default)]
    not_in: HashMap<String, Vec<String>>,
    #[serde(default)]
    regex: HashMap<String, String>,
}

#[derive(Deserialize)]
struct BuiltinDef {
    id: String,
    title: String,
    description: String,
    severity: String,
    category: String,
    decoder: String,
    entity_field: String,
    tags: Vec<String>,
    level: String,
    source: String,
    product: String,
    #[serde(default)]
    order: i64,
    #[serde(rename = "match")]
    match_: RuleMatch,
}

#[derive(Deserialize)]
struct Constraint {
    field: String,
    mods: Vec<String>,
    values: Vec<String>,
}

#[derive(Deserialize)]
struct WazuhDef {
    id: String,
    title: String,
    description: String,
    severity: String,
    category: String,
    decoder: String,
    entity_field: String,
    tags: Vec<String>,
    level: String,
    source: String,
    product: String,
    enabled: bool,
    ast: Value,
    selections: HashMap<String, Vec<Constraint>>,
    #[serde(default)]
    required: Vec<String>,
}

#[derive(Deserialize)]
struct IocsDef {
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    hashes: Vec<String>,
}

#[derive(Clone)]
enum Pat {
    Fast(FastRegex),
    Slow(SlowRegex),
}

impl Pat {
    fn is_match(&self, text: &str) -> bool {
        match self {
            Pat::Fast(r) => r.is_match(text),
            Pat::Slow(r) => r.is_match(text).unwrap_or(false),
        }
    }
    fn capture_map(&self, text: &str) -> Option<HashMap<String, String>> {
        match self {
            Pat::Fast(r) => r.captures(text).map(|caps| {
                let mut out = HashMap::new();
                for name in r.capture_names().flatten() {
                    out.insert(name.to_string(), caps.name(name).map(|m| m.as_str().to_string()).unwrap_or_default());
                }
                out
            }),
            Pat::Slow(r) => r.captures(text).ok().flatten().map(|caps| {
                let mut out = HashMap::new();
                for name in r.capture_names().flatten() {
                    out.insert(name.to_string(), caps.name(name).map(|m| m.as_str().to_string()).unwrap_or_default());
                }
                out
            }),
        }
    }
    fn replace_ctx(&self, text: &str, ctx: &HashMap<String, String>) -> String {
        match self {
            Pat::Fast(r) => r.replace_all(text, |caps: &regex::Captures| {
                caps.get(1).and_then(|m| ctx.get(m.as_str())).cloned().unwrap_or_default()
            }).into_owned(),
            Pat::Slow(r) => r.replace_all(text, |caps: &fancy_regex::Captures| {
                caps.get(1).and_then(|m| ctx.get(m.as_str())).cloned().unwrap_or_default()
            }).into_owned(),
        }
    }
}

struct Decoder {
    name: String,
    programs: Vec<String>,
    regex: Option<Pat>,
}

struct Builtin {
    rule: BuiltinDef,
    regexes: HashMap<String, Option<Pat>>,
}

struct WazuhSelection {
    field: String,
    mods: Vec<String>,
    values: Vec<String>,
    regexes: Vec<Option<Pat>>,
}

struct Wazuh {
    rule: WazuhDef,
    selections: HashMap<String, Vec<WazuhSelection>>,
}

struct Iocs {
    ips: HashSet<String>,
    domains: HashSet<String>,
    hashes: HashSet<String>,
}

struct Engine {
    decoders: Vec<Decoder>,
    decoders_by_program: HashMap<String, Vec<usize>>,
    decoder_wildcard: Vec<usize>,
    builtin_by_decoder: HashMap<String, Vec<Builtin>>,
    builtin_wildcard: Vec<Builtin>,
    wazuh_any: Vec<Wazuh>,
    wazuh_by_program: HashMap<String, Vec<Wazuh>>,
    iocs: Iocs,
    prefix_re: Option<Pat>,
    http_re: Option<Pat>,
    template_re: Option<Pat>,
    ipv4_re: Option<FastRegex>,
    domain_re: Option<FastRegex>,
    execve_re: Option<FastRegex>,
    sha_re: Option<FastRegex>,
}

fn compile(pat: &str) -> Option<Pat> {
    // Prefer the linear-time regex engine (SIMD, no backtracking). Only a
    // pattern with lookaround/backreferences falls back to fancy-regex.
    if let Ok(r) = FastRegex::new(pat) {
        return Some(Pat::Fast(r));
    }
    SlowRegex::new(pat).ok().map(Pat::Slow)
}

fn is_match(re: &Pat, text: &str) -> bool {
    re.is_match(text)
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn lower(s: &str) -> String {
    s.to_lowercase()
}

fn glob_match(pattern: &str, value: &str) -> bool {
    fn go(p: &[char], v: &[char]) -> bool {
        if p.is_empty() { return v.is_empty(); }
        match p[0] {
            '*' => go(&p[1..], v) || (!v.is_empty() && go(p, &v[1..])),
            '?' => !v.is_empty() && go(&p[1..], &v[1..]),
            c => !v.is_empty() && c == v[0] && go(&p[1..], &v[1..]),
        }
    }
    go(&pattern.chars().collect::<Vec<_>>(), &value.chars().collect::<Vec<_>>())
}

impl Engine {
    fn new(bundle: Bundle) -> Self {
        let mut decoders = Vec::new();
        let mut decoders_by_program: HashMap<String, Vec<usize>> = HashMap::new();
        let mut decoder_wildcard = Vec::new();
        for d in bundle.decoders {
            let idx = decoders.len();
            let programs = d.programs;
            if programs.iter().any(|p| p == "*") {
                decoder_wildcard.push(idx);
            }
            for p in &programs {
                if p != "*" {
                    decoders_by_program.entry(p.to_lowercase()).or_default().push(idx);
                }
            }
            decoders.push(Decoder { name: d.name, programs, regex: compile(&format!("(?i){}", d.regex)) });
        }
        let mut builtin_by_decoder: HashMap<String, Vec<Builtin>> = HashMap::new();
        let mut builtin_wildcard = Vec::new();
        let mut builtins: Vec<Builtin> = bundle.builtin.into_iter().map(|r| {
            let mut regexes = HashMap::new();
            for (k, pat) in r.match_.regex.iter() {
                regexes.insert(k.clone(), compile(&format!("(?i){}", pat)));
            }
            Builtin { rule: r, regexes }
        }).collect();
        builtins.sort_by_key(|b| b.rule.order);
        for b in builtins {
            if b.rule.decoder == "*" {
                builtin_wildcard.push(b);
            } else {
                builtin_by_decoder.entry(b.rule.decoder.clone()).or_default().push(b);
            }
        }
        let mut wazuh_any = Vec::new();
        let mut wazuh_by_program: HashMap<String, Vec<Wazuh>> = HashMap::new();
        for r in bundle.wazuh {
            if !r.enabled { continue; }
            let mut selections: HashMap<String, Vec<WazuhSelection>> = HashMap::new();
            for (name, cons) in r.selections.iter() {
                let mut out = Vec::new();
                for c in cons {
                    let low_value = lower(&c.field);
                    let _ = low_value;
                    let mut regexes = Vec::new();
                    if c.mods.iter().any(|m| m == "re") {
                        for v in &c.values {
                            regexes.push(compile(&format!("(?i){}", v)));
                        }
                    }
                    out.push(WazuhSelection {
                        field: c.field.clone(), mods: c.mods.clone(), values: c.values.clone(),
                        regexes,
                    });
                }
                selections.insert(name.clone(), out);
            }
            let rule = Wazuh { rule: r, selections };
            let product = rule.rule.product.clone();
            if product.is_empty() || product.starts_with("normalized-") || product.starts_with("wazuh-") {
                wazuh_any.push(rule);
            } else if let Some(programs) = bundle.product_programs.get(&product) {
                for p in programs {
                    wazuh_by_program.entry(p.to_lowercase()).or_default().push(Wazuh {
                        rule: WazuhDef {
                            id: rule.rule.id.clone(), title: rule.rule.title.clone(),
                            description: rule.rule.description.clone(), severity: rule.rule.severity.clone(),
                            category: rule.rule.category.clone(), decoder: rule.rule.decoder.clone(),
                            entity_field: rule.rule.entity_field.clone(), tags: rule.rule.tags.clone(),
                            level: rule.rule.level.clone(), source: rule.rule.source.clone(),
                            product: rule.rule.product.clone(), enabled: true,
                            ast: rule.rule.ast.clone(), selections: HashMap::new(),
                            required: rule.rule.required.clone(),
                        },
                        selections: clone_selections(&rule.selections),
                    });
                }
            }
        }
        let mut ioc_ips = HashSet::new();
        for v in bundle.iocs.ips { ioc_ips.insert(v); }
        let mut ioc_domains = HashSet::new();
        for v in bundle.iocs.domains { ioc_domains.insert(lower(&v)); }
        let mut ioc_hashes = HashSet::new();
        for v in bundle.iocs.hashes { ioc_hashes.insert(lower(&v)); }
        Engine {
            decoders,
            decoders_by_program,
            decoder_wildcard,
            builtin_by_decoder,
            builtin_wildcard,
            wazuh_any,
            wazuh_by_program,
            iocs: Iocs { ips: ioc_ips, domains: ioc_domains, hashes: ioc_hashes },
            prefix_re: compile(r"^(?:(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+)?(?P<prog>[A-Za-z0-9_./-]+)(?:\[\d+\])?:\s?(?P<msg>.*)$"),
            http_re: compile(r#""[A-Z]+ \S+ HTTP/\d(?:\.\d)?""#),
            template_re: compile(r"\{([A-Za-z0-9_.-]+)\}"),
            ipv4_re: FastRegex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").ok(),
            domain_re: FastRegex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b").ok(),
            execve_re: FastRegex::new(r#"\ba(\d+)(?:\[\d+\])?=("[^"]*"|\S+)"#).ok(),
            sha_re: FastRegex::new(r"\b[a-fA-F0-9]{64}\b").ok(),
        }
    }
}

fn clone_selections(src: &HashMap<String, Vec<WazuhSelection>>) -> HashMap<String, Vec<WazuhSelection>> {
    let mut out: HashMap<String, Vec<WazuhSelection>> = HashMap::new();
    for (k, cons) in src {
        let mut v = Vec::new();
        for c in cons {
            v.push(WazuhSelection {
                field: c.field.clone(), mods: c.mods.clone(), values: c.values.clone(),
                regexes: c.regexes.clone(),
            });
        }
        out.insert(k.clone(), v);
    }
    out
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "@_.-".contains(c))
}

/// Keep in step with `_program_and_message` in alderson_fleet/manager/detection.py.
fn program_and_message(raw: &str, source: &str, engine: &Engine) -> (String, String) {
    if raw.starts_with("type=") && lower(raw).contains("audit(") {
        return ("audit".into(), raw.to_string());
    }
    let src = lower(source);
    let mut prog = String::new();
    let mut msg = raw.to_string();
    if !raw.starts_with("type=") {
        if let Some(c) = engine.prefix_re.as_ref().and_then(|re| re.capture_map(raw)) {
            prog = c.get("prog").map(|x| lower(x)).unwrap_or_default();
            msg = c.get("msg").cloned().unwrap_or_default();
        }
    }
    if prog.starts_with(|c: char| c.is_ascii_digit()) { // a timestamp, not a program
        prog.clear();
        msg = raw.to_string();
    }
    if let Some(ident) = src.strip_prefix("journald:") {
        let ident = ident.strip_suffix(".service").unwrap_or(ident);
        if is_ident(ident) && ident != prog {
            prog = ident.to_string();
            msg = raw.to_string();
        }
    }
    let prog = match prog.as_str() {
        "sshd-session" | "sshd-auth" => "sshd".to_string(),
        "httpd" | "apache2" => "apache".to_string(),
        "auditd" => "audit".to_string(),
        "crond" => "cron".to_string(),
        _ => prog.clone(),
    };
    let keeps_name = ["haproxy","nginx","apache","sshd","sudo","kernel","systemd","cron"].contains(&prog.as_str());
    if !keeps_name && engine.http_re.as_ref().map(|re| is_match(re, raw)).unwrap_or(false) {
        return ("http".into(), msg);
    }
    if !prog.is_empty() { return (prog, msg); }
    for name in ["sshd","ssh","sudo","cron","docker","kernel","audit","systemd","nginx","apache","http","haproxy"] {
        if src.contains(name) { return (name.into(), raw.to_string()); }
    }
    let ident = if let Some((_, right)) = src.split_once(':') { right } else { src.as_str() };
    let ident = ident.strip_suffix(".service").unwrap_or(ident);
    if is_ident(ident) { return (ident.into(), raw.to_string()); }
    (String::new(), raw.to_string())
}

/// The plain arguments of an auditd EXECVE record (quoted, hex and split values).
fn execve_args(raw: &str, engine: &Engine) -> Vec<String> {
    let mut args: std::collections::BTreeMap<u32, String> = std::collections::BTreeMap::new();
    let Some(re) = &engine.execve_re else { return Vec::new(); };
    for c in re.captures_iter(raw) {
        let Ok(index) = c[1].parse::<u32>() else { continue; };
        let value = &c[2];
        let text = if value.starts_with('"') {
            value.trim_matches('"').to_string()
        } else if value == "(null)" {
            String::new()
        } else if value.len() % 2 == 0 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
            let bytes: Vec<u8> = (0..value.len()).step_by(2)
                .filter_map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok()).collect();
            String::from_utf8_lossy(&bytes).replace('\0', " ").replace('\n', "; ")
        } else {
            value.to_string()
        };
        args.entry(index).or_default().push_str(&text);
    }
    args.into_values().collect()
}

fn decode(engine: &Engine, program: &str, message: &str) -> (String, HashMap<String, String>) {
    let ids: Vec<usize> = if let Some(v) = engine.decoders_by_program.get(program) {
        let mut ids = v.clone();
        for w in &engine.decoder_wildcard {
            if !ids.contains(w) { ids.push(*w); }
        }
        ids
    } else {
        engine.decoder_wildcard.clone()
    };
    let mut ids = ids;
    ids.sort_unstable();
    for idx in ids {
        let d = &engine.decoders[idx];
        if let Some(re) = &d.regex {
            if let Some(fields) = re.capture_map(message) {
                return (d.name.clone(), fields);
            }
        }
    }
    (String::new(), HashMap::new())
}

fn outcome(text: &str) -> String {
    let low = lower(text);
    for w in ["fail","failure","denied","invalid","reject","refused","not allowed","incorrect","error","segfault"] {
        if low.contains(w) { return "failure".into(); }
    }
    for w in ["accepted","success","successful","opened","succeeded","allowed","started"] {
        if low.contains(w) { return "success".into(); }
    }
    String::new()
}

fn integration(program: &str) -> String {
    match program {
        "docker" | "dockerd" => "docker".into(),
        "apache" | "http" | "nginx" => "apache-http".into(),
        "haproxy" => "haproxy".into(),
        "audit" => "auditd".into(),
        _ => "syslog".into(),
    }
}

fn fmt_template(text: &str, ctx: &HashMap<String, String>, re: &Option<Pat>) -> String {
    let Some(re) = re else { return text.to_string(); };
    re.replace_ctx(text, ctx)
}

fn wazuh_field_matches(actual: &str, constraint: &WazuhSelection) -> bool {
    let low = lower(actual);
    let mods = &constraint.mods;
    let need_all = mods.iter().any(|m| m == "all");
    if constraint.values.is_empty() { return false; }
    if mods.iter().any(|m| m == "re") {
        let vals = if need_all {
            constraint.values.iter().enumerate().all(|(i, _)| {
                constraint.regexes.get(i).and_then(|r| r.as_ref()).map(|re| is_match(re, actual)).unwrap_or(false)
            })
        } else {
            constraint.regexes.iter().any(|r| r.as_ref().map(|re| is_match(re, actual)).unwrap_or(false))
        };
        return vals;
    }
    let contains = mods.iter().any(|m| m == "contains");
    let startsw = mods.iter().any(|m| m == "startswith");
    let endsw = mods.iter().any(|m| m == "endswith");
    let one = |expected: &String| -> bool {
        let e = expected.as_str();
        if contains { low.contains(e) }
        else if startsw { low.starts_with(e) }
        else if endsw { low.ends_with(e) }
        else if e == "*" { !actual.is_empty() }
        else if e.contains('*') || e.contains('?') { glob_match(e, &low) }
        else { low == e }
    };
    if need_all { constraint.values.iter().all(one) } else { constraint.values.iter().any(one) }
}

fn eval_ast(node: &Value, selections: &HashMap<String, Vec<WazuhSelection>>, ctx: &HashMap<String, String>) -> bool {
    let arr = match node.as_array() { Some(a) => a, None => return false };
    if arr.is_empty() { return false; }
    let kind = arr[0].as_str().unwrap_or("");
    match kind {
        "id" => {
            let name = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
            let Some(cons) = selections.get(name) else { return false; };
            cons.iter().all(|c| {
                let actual = ctx.get(&c.field).cloned().unwrap_or_default();
                wazuh_field_matches(&actual, c)
            })
        }
        "not" => !eval_ast(arr.get(1).unwrap_or(&Value::Null), selections, ctx),
        "and" => eval_ast(arr.get(1).unwrap_or(&Value::Null), selections, ctx)
            && eval_ast(arr.get(2).unwrap_or(&Value::Null), selections, ctx),
        "or" => eval_ast(arr.get(1).unwrap_or(&Value::Null), selections, ctx)
            || eval_ast(arr.get(2).unwrap_or(&Value::Null), selections, ctx),
        "of" => {
            let mode = arr.get(1).and_then(|v| v.as_str()).unwrap_or("all");
            let pattern = arr.get(2).and_then(|v| v.as_str()).unwrap_or("");
            let mut hits = 0;
            let mut total = 0;
            let names: Vec<&String> = selections.keys().filter(|n| glob_match(pattern, n)).collect();
            for name in &names {
                total += 1;
                if let Some(cons) = selections.get(*name) {
                    if cons.iter().all(|c| wazuh_field_matches(ctx.get(&c.field).map(|x| x.as_str()).unwrap_or(""), c)) {
                        hits += 1;
                    }
                }
            }
            if total == 0 { false }
            else if mode == "all" { hits == total }
            else if let Some(rest) = mode.strip_prefix("count:") {
                rest.parse::<usize>().map(|n| hits >= n).unwrap_or(false)
            } else { false }
        }
        _ => false,
    }
}

fn derive(wazuh: &Wazuh, ctx: &HashMap<String, String>, engine: &Engine, event: &Value, agent_id: &str, source: &str, surface: &str, raw: &str, text: &str, command: &str) -> Vec<Value> {
    let rule = &wazuh.rule;
    let mut entity = if rule.entity_field.is_empty() {
        String::new()
    } else {
        ctx.get(&rule.entity_field).cloned().unwrap_or_default()
    };
    if entity.is_empty() && rule.source == "wazuh" {
        for k in ["source.ip", "file.path", "user.name", "host.name"] {
            if let Some(v) = ctx.get(k) { if !v.is_empty() { entity = v.clone(); break; } }
        }
    }
    if entity.is_empty() { entity = truncate(command, 200); }
    if entity.is_empty() { entity = event.get("entity_id").and_then(|v| v.as_str()).unwrap_or("").to_string(); }
    let _ = agent_id;
    let title = truncate(&fmt_template(&rule.title, ctx, &engine.template_re).trim(), 200);
    let mut description = truncate(&fmt_template(&rule.description, ctx, &engine.template_re).trim(), 1000);
    if !rule.tags.is_empty() {
        description = format!("{} [{}]", description, rule.tags.join(", ")).trim().to_string();
    }
    let mut m = Map::new();
    m.insert("tier".into(), json!("rule"));
    m.insert("severity".into(), json!(rule.severity));
    m.insert("rule_level".into(), json!(rule.level));
    m.insert("rule_source".into(), json!(rule.source));
    m.insert("rule_tags".into(), json!(rule.tags.join(", ")));
    m.insert("rule_product".into(), json!(rule.product));
    m.insert("category".into(), json!(rule.category));
    m.insert("source".into(), json!(source));
    m.insert("surface".into(), json!(surface));
    m.insert("entity_id".into(), json!(truncate(&entity, 200)));
    m.insert("template_key".into(), json!(format!("rule:{}", rule.id)));
    m.insert("dedupe_key".into(), json!(format!("{}|rule|{}|{}", agent_id, rule.id, entity)));
    m.insert("title".into(), json!(title));
    m.insert("description".into(), json!(description));
    m.insert("syntax_evidence".into(), json!(truncate(text, 200)));
    m.insert("event_score".into(), event.get("event_score").cloned().unwrap_or(Value::Null));
    m.insert("entity_score".into(), event.get("entity_score").cloned().unwrap_or(Value::Null));
    m.insert("raw".into(), json!(raw));
    vec![Value::Object(m)]
}

fn detect_event(engine: &Engine, agent_id: &str, event: &Value) -> Vec<Value> {
    let raw = event.get("raw").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let source = event.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let category = event.get("category").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let surface = event.get("surface").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let host = event.get("host").and_then(|v| v.as_str()).map(|s| s.to_string()).unwrap_or_else(|| agent_id.to_string());
    let (program, mut message) = program_and_message(&raw, &source, engine);
    let (decoder_name, mut fields) = decode(engine, &program, &message);
    // text: what the rules look at; raw stays the original line in the alert
    let mut text = raw.clone();
    let mut full_command = String::new();
    if raw.starts_with("type=EXECVE") {
        let argv = execve_args(&raw, engine);
        full_command = argv.join(" ");
        if !full_command.trim().is_empty() {
            text = full_command.clone();
            message = full_command.clone();
            fields.insert("exe".into(), argv[0].clone());
            fields.insert("args".into(), full_command.clone());
            fields.insert("command".into(), full_command.clone());
        }
    }
    let mut ctx: HashMap<String, String> = HashMap::new();
    for (k, v) in &fields { ctx.insert(k.clone(), v.clone()); }
    ctx.insert("raw".into(), text.clone());
    ctx.insert("message".into(), message.clone());
    ctx.insert("program".into(), program.clone());
    ctx.insert("category".into(), category.clone());
    ctx.insert("source".into(), source.clone());
    ctx.insert("host".into(), host.clone());
    let comm = fields.get("comm").cloned().unwrap_or_default();
    let msg_field = fields.get("msg").cloned().unwrap_or_default();
    let exe = fields.get("exe").cloned().unwrap_or_default();
    let args = fields.get("args").cloned().unwrap_or_default();
    let command = fields.get("command").cloned().unwrap_or_default();
    let pid = fields.get("pid").cloned().unwrap_or_default();
    let user = fields.get("user").cloned().unwrap_or_default();
    let actor = fields.get("actor").cloned().unwrap_or_default();
    let runas = fields.get("runas").cloned().unwrap_or_default();
    let src_ip = fields.get("src_ip").cloned().unwrap_or_default();
    let port = fields.get("port").cloned().unwrap_or_default();
    let path = fields.get("path").cloned().unwrap_or_default();
    let method = fields.get("method").cloned().unwrap_or_default();
    let action = fields.get("action").or_else(|| fields.get("verb")).cloned().unwrap_or_default();
    let level = fields.get("level").cloned().unwrap_or_default();
    let audit_type = raw.split_whitespace().next().and_then(|w| w.strip_prefix("type=")).unwrap_or("").to_string();
    let mut proc_name = program.clone();
    if program == "audit" {
        if !comm.is_empty() { proc_name = comm.clone(); }
        else if !exe.is_empty() { proc_name = exe.rsplit('/').next().unwrap_or("").to_string(); }
    }
    let mut action_value = fields.get("action").or_else(|| fields.get("verb")).cloned().unwrap_or_default();
    if program == "audit" && action_value.is_empty() {
        let success = fields.get("success").cloned().unwrap_or_default().to_lowercase();
        if audit_type == "EXECVE" || (audit_type == "SYSCALL" && (success == "yes" || success == "1" || success == "true")) {
            action_value = "started".into();
        }
    }
    let dataset = integration(&program);
    let field = |k: &str| fields.get(k).cloned().unwrap_or_default();
    let mut event_code = if !audit_type.is_empty() { audit_type } else { field("type") };
    let mut event_outcome = outcome(&format!("{} {}", text, message));
    let mut url_path = String::new();
    let mut url_query = String::new();
    if decoder_name == "http_access" {
        let (p, q) = path.split_once('?').unwrap_or((path.as_str(), ""));
        url_path = p.to_string();
        url_query = q.to_string();
        if program == "haproxy" { action_value = "http-request".into(); }
    } else if decoder_name == "docker_event" {
        let shell = field("shell");
        event_code = if shell.is_empty() { action_value.clone() } else { format!("exec_start: {}", shell) };
        let exit = field("exit");
        let failed = !exit.is_empty() && exit != "0" && field("stopped").is_empty();
        event_outcome = if failed { "failure".into() } else { "success".into() };
    }
    let ecs_category = match category.as_str() {
        "auth" => "authentication".to_string(),
        "http" => "web".to_string(),
        "audit" | "docker" => "process".to_string(),
        "systemd" | "kernel" => "host".to_string(),
        _ => category.clone(),
    };
    let wazuh_ctx: Vec<(&str, String)> = vec![
        ("message", if message.is_empty() { text.clone() } else { message.clone() }),
        ("process.name", proc_name),
        ("process.command_line", if !command.is_empty() { command.clone() } else if !args.is_empty() { args.clone() } else { msg_field.clone() }),
        ("process.executable", exe.clone()),
        ("process.args", if !args.is_empty() { args.clone() } else { command.clone() }),
        ("process.pid", pid.clone()),
        ("user.name", if !user.is_empty() { user.clone() } else { actor.clone() }),
        ("user.target.name", if !runas.is_empty() { runas.clone() } else { user.clone() }),
        ("source.ip", src_ip.clone()),
        ("source.address", src_ip.clone()),
        ("destination.port", port.clone()),
        ("file.path", path.clone()),
        ("url.original", path.clone()),
        ("http.request.method", method.clone()),
        ("event.action", action_value),
        ("event.code", event_code),
        ("event.dataset", dataset),
        ("event.category", ecs_category),
        ("event.kind", "event".into()),
        ("event.outcome", event_outcome),
        ("wazuh.integration.name", integration(&program)),
        ("host.name", host.clone()),
        ("log.level", level.clone()),
        ("url.path", url_path),
        ("url.query", url_query),
        ("http.response.status_code", field("status")),
        ("http.request.referrer", field("ref")),
        ("user_agent.original", field("ua")),
        ("group.name", field("group")),
        ("package.name", field("pkg")),
        ("service.name", field("unit")),
        ("container.name", field("container")),
        ("container.image.name", field("image")),
        ("orchestrator.resource.type", field("rtype")),
        ("network.name", field("network")),
    ];
    for (k, v) in wazuh_ctx { ctx.insert(k.into(), v); }
    let low_ctx: HashMap<String, String> = ctx.iter().map(|(k, v)| (k.clone(), lower(v))).collect();
    let mut out: Vec<Value> = Vec::new();

    // built-in rules, indexed by decoder (wildcard rules apply to every decoder)
    let mut builtin_rules: Vec<&Builtin> = Vec::new();
    if let Some(v) = engine.builtin_by_decoder.get(&decoder_name) { builtin_rules.extend(v.iter()); }
    builtin_rules.extend(engine.builtin_wildcard.iter());
    builtin_rules.sort_by_key(|b| b.rule.order);
    for b in builtin_rules {
        let r = &b.rule;
        if r.decoder != "*" && r.decoder != decoder_name { continue; }
        let mut ok = true;
        for (k, expected) in &r.match_.equals {
            if low_ctx.get(k).cloned().unwrap_or_default() != *expected { ok = false; break; }
        }
        if !ok { continue; }
        for (k, vals) in &r.match_.in_ {
            if !vals.iter().any(|v| *v == low_ctx.get(k).cloned().unwrap_or_default()) { ok = false; break; }
        }
        if !ok { continue; }
        for (k, vals) in &r.match_.not_in {
            if vals.iter().any(|v| *v == low_ctx.get(k).cloned().unwrap_or_default()) { ok = false; break; }
        }
        if !ok { continue; }
        for (k, re) in &b.regexes {
            let Some(re) = re else { ok = false; break; };
            if !is_match(re, ctx.get(k).map(|x| x.as_str()).unwrap_or("")) { ok = false; break; }
        }
        if !ok { continue; }
        let mut w = WazuhDef {
            id: r.id.clone(), title: r.title.clone(), description: r.description.clone(),
            severity: r.severity.clone(), category: r.category.clone(), decoder: r.decoder.clone(),
            entity_field: r.entity_field.clone(), tags: r.tags.clone(), level: r.level.clone(),
            source: r.source.clone(), product: r.product.clone(), enabled: true,
            ast: Value::Null, selections: HashMap::new(), required: Vec::new(),
        };
        if w.entity_field.is_empty() { w.entity_field = r.entity_field.clone(); }
        let pseudo = Wazuh { rule: w, selections: HashMap::new() };
        out.extend(derive(&pseudo, &ctx, engine, event, agent_id, &source, &surface, &raw, &text, &full_command));
    }

    // Wazuh rules: generic + product-specific
    let mut wazuh_rules: Vec<&Wazuh> = engine.wazuh_any.iter().collect();
    if let Some(v) = engine.wazuh_by_program.get(&program) { wazuh_rules.extend(v.iter()); }
    for w in wazuh_rules {
        if !w.rule.required.is_empty() {
            if w.rule.required.iter().any(|f| ctx.get(f).map(|v| v.is_empty()).unwrap_or(true)) { continue; }
        }
        if !eval_ast(&w.rule.ast, &w.selections, &ctx) { continue; }
        out.extend(derive(w, &ctx, engine, event, agent_id, &source, &surface, &raw, &text, &full_command));
    }

    // IoCs
    let mut ioc_hits: Vec<(String, String)> = Vec::new();
    if !engine.iocs.ips.is_empty() {
        let mut candidates: HashSet<String> = HashSet::new();
        if let Some(re) = &engine.ipv4_re {
            for m in re.find_iter(&text) { candidates.insert(m.as_str().to_string()); }
        }
        for v in fields.values() { candidates.insert(v.clone()); }
        let mut hits: Vec<String> = candidates.into_iter().filter(|ip| engine.iocs.ips.contains(ip)).collect();
        hits.sort();
        for ip in hits { ioc_hits.push(("ip".into(), ip)); }
    }
    if !engine.iocs.domains.is_empty() {
        if let Some(re) = &engine.domain_re {
            let mut seen: HashSet<String> = HashSet::new();
            for m in re.find_iter(&text) {
                let host = m.as_str().to_lowercase();
                let trimmed = host.trim_end_matches('.');
                let labels: Vec<&str> = trimmed.split('.').collect();
                for i in 0..labels.len().saturating_sub(1) {
                    let cand = labels[i..].join(".");
                    if engine.iocs.domains.contains(&cand) && seen.insert(cand.clone()) {
                        ioc_hits.push(("domain".into(), cand));
                    }
                }
            }
        }
    }
    if !engine.iocs.hashes.is_empty() {
        if let Some(re) = &engine.sha_re {
            let mut found: HashSet<String> = HashSet::new();
            for m in re.find_iter(&text) { found.insert(m.as_str().to_lowercase()); }
            let mut hits: Vec<String> = found.into_iter().filter(|h| engine.iocs.hashes.contains(h)).collect();
            hits.sort();
            for h in hits { ioc_hits.push(("sha256".into(), h)); }
        }
    }
    for (kind, value) in ioc_hits {
        let mut m = Map::new();
        m.insert("tier".into(), json!("rule"));
        m.insert("severity".into(), json!("HIGH"));
        m.insert("rule_level".into(), json!("high"));
        m.insert("rule_source".into(), json!("ioc"));
        m.insert("rule_tags".into(), json!("ioc"));
        m.insert("rule_product".into(), json!(""));
        m.insert("category".into(), json!("ioc"));
        m.insert("source".into(), json!(source));
        m.insert("surface".into(), json!(surface));
        m.insert("entity_id".into(), json!(truncate(&value, 200)));
        m.insert("template_key".into(), json!(format!("ioc:{}", kind)));
        m.insert("dedupe_key".into(), json!(format!("{}|ioc|{}|{}", agent_id, kind, value)));
        m.insert("title".into(), json!(truncate(&format!("Known-bad {} seen: {}", kind, value), 200)));
        m.insert("description".into(), json!("An event matched a known-bad indicator (kind).".replace("kind", &kind)));
        m.insert("syntax_evidence".into(), json!(truncate(&text, 200)));
        m.insert("event_score".into(), event.get("event_score").cloned().unwrap_or(Value::Null));
        m.insert("entity_score".into(), event.get("entity_score").cloned().unwrap_or(Value::Null));
        m.insert("raw".into(), json!(raw));
        out.push(Value::Object(m));
    }
    out
}

fn main() {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut first = String::new();
    if input.read_line(&mut first).unwrap_or(0) == 0 { return; }
    let bundle: Bundle = match serde_json::from_str(&first) {
        Ok(b) => b, Err(e) => { eprintln!("rules: {e}"); std::process::exit(2); }
    };
    let engine = Engine::new(bundle);
    let stdout = io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "{{\"ready\":true}}").ok(); out.flush().ok();
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line).unwrap_or(0) == 0 { break; }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v, Err(e) => { writeln!(out, "{{\"error\":\"{}\"}}", e.to_string().replace('"', "'")).ok(); out.flush().ok(); continue; }
        };
        let agent_id = req.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
        let events = req.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut results: Vec<Value> = Vec::new();
        for ev in &events {
            let alerts = detect_event(&engine, agent_id, ev);
            results.push(Value::Array(alerts));
        }
        let resp = json!({"results": results});
        writeln!(out, "{}", resp).ok(); out.flush().ok();
    }
}
