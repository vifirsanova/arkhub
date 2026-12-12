use crossterm::{
    cursor,
    event::{self, Event, KeyCode},
    execute,
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use frost_demo::dkg::*;
use frost_demo::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};
use zeroize::Zeroizing;
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn wrapped(b: &[u8]) -> String {
    hex(b)
        .as_bytes()
        .chunks(32)
        .map(|x| std::str::from_utf8(x).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n    ")
}
struct Screen;
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    terminal::enable_raw_mode()?;
    let _screen = Screen;
    execute!(io::stdout(), EnterAlternateScreen, cursor::Hide)?;
    let (mut n, mut k, mut message) = ("5".to_string(), "3".to_string(), String::new());
    let (mut field, mut page, mut top, mut choice) = (0usize, 0usize, 0usize, 0usize);
    let mut registry_dir = tempfile::tempdir()?;
    let mut keys: BTreeMap<Identifier, KeyPackage> = BTreeMap::new();
    let mut public: Option<PublicKeyPackage> = None;
    let mut nonces: BTreeMap<Identifier, SigningNonces> = BTreeMap::new();
    let mut commits: BTreeMap<Identifier, SigningCommitments> = BTreeMap::new();
    let mut selected: BTreeSet<Identifier> = BTreeSet::new();
    let mut shares: BTreeMap<Identifier, SignatureShare> = BTreeMap::new();
    let mut sig: Option<Signature> = None;
    let mut results = String::new();
    let mut insufficient_result = String::new();
    let mut status = String::new();
    let mut unlocked = 0usize;
    loop {
        let mut lines: Vec<String> = vec![
            "FROST / Ed25519 — engineer demo (NOT FOR PRODUCTION)".into(),
            "Q: quit (outside input) | ←/→: previous/next completed screen | ↑/↓: scroll/select"
                .into(),
            String::new(),
        ];
        match page {
            0 => {
                lines.push("SETUP · Tab switches field; Enter generates".into());
                lines.push(format!("{} n: {}", if field == 0 { ">" } else { " " }, n));
                lines.push(format!("{} k: {}", if field == 1 { ">" } else { " " }, k));
            }
            1 => {
                lines.push(
                    "KEYS · Enter to message; secret key prefixes shown only for demo".into(),
                );
                if let Some(ref pk) = public {
                    let p: &PublicKeyPackage = pk;
                    lines.push(format!(
                        "Group public key:\n    {}",
                        wrapped(&p.verifying_key().serialize()?)
                    ));
                }
                for (id, key) in &keys {
                    let v = Zeroizing::new(serde_json::to_vec(key)?);
                    lines.push(format!(
                        "Participant {}\n  KeyPackage prefix: {}",
                        wrapped(&id.serialize()),
                        wrapped(&v[..16.min(v.len())])
                    ));
                }
            }
            2 => {
                lines.push("MESSAGE · Enter fixes message and generates Round 1".into());
                lines.push(format!("> {message}_"));
            }
            3 => {
                lines.push(format!(
                    "ROUND 1 · Space toggles; Enter signs, select exactly {}",
                    k
                ));
                for (j, (id, c)) in commits.iter().enumerate() {
                    lines.push(format!(
                        "{} [{}] {}\n    {}",
                        if choice == j { ">" } else { " " },
                        if selected.contains(id) { "x" } else { " " },
                        wrapped(&id.serialize()),
                        wrapped(&[c.hiding().serialize()?, c.binding().serialize()?].concat())
                    ));
                }
            }
            4 => {
                lines.push("ROUND 2 · Enter aggregates; k−1 rejection shown below".into());
                lines.push(insufficient_result.clone());
                for (id, share) in &shares {
                    lines.push(format!(
                        "{}\n    {}",
                        wrapped(&id.serialize()),
                        wrapped(&share.serialize())
                    ));
                }
            }
            5 => {
                lines.push("AGGREGATE · Enter verifies".into());
                if let Some(s) = sig {
                    lines.push(format!("Signature:\n    {}", wrapped(s.as_ref())));
                }
            }
            _ => {
                lines.push("VERIFY".into());
                lines.push(results.clone());
            }
        }
        if !status.is_empty() {
            lines.push(format!("\n! {status}"));
        }
        let text = lines.join("\n");
        let all: Vec<_> = text.lines().collect();
        let (_, height) = terminal::size()?;
        let h = height.saturating_sub(1) as usize;
        if top >= all.len() {
            top = all.len().saturating_sub(1);
        }
        execute!(io::stdout(), cursor::MoveTo(0, 0), Clear(ClearType::All))?;
        for line in all.iter().skip(top).take(h) {
            print!("{}\r\n", line);
        }
        io::stdout().flush()?;
        let Event::Key(ev) = event::read()? else {
            continue;
        };
        if ev.kind != event::KeyEventKind::Press {
            continue;
        }
        if ev.code == KeyCode::Esc || (ev.code == KeyCode::Char('q') && page != 0 && page != 2) {
            break;
        }
        match ev.code {
            KeyCode::Left if page > 0 => {
                page -= 1;
                top = 0;
                status.clear();
            }
            KeyCode::Right if page < unlocked => {
                page += 1;
                top = 0;
                status.clear();
            }
            KeyCode::Down if page == 3 => {
                choice = (choice + 1).min(commits.len().saturating_sub(1));
                top = (choice * 4).saturating_sub(1);
            }
            KeyCode::Up if page == 3 => {
                choice = choice.saturating_sub(1);
                top = (choice * 4).saturating_sub(1);
            }
            KeyCode::Down => {
                top = (top + 1).min(all.len().saturating_sub(1));
            }
            KeyCode::Up => {
                top = top.saturating_sub(1);
            }
            KeyCode::Tab if page == 0 => field = 1 - field,
            KeyCode::Backspace if page == 0 => {
                if field == 0 {
                    n.pop();
                } else {
                    k.pop();
                }
            }
            KeyCode::Char(c) if page == 0 && c.is_ascii_digit() => {
                let f = if field == 0 { &mut n } else { &mut k };
                if f.len() < 3 {
                    f.push(c);
                }
            }
            KeyCode::Backspace if page == 2 && unlocked < 3 => {
                message.pop();
            }
            KeyCode::Char(c) if page == 2 && unlocked < 3 => message.push(c),
            KeyCode::Char(' ') if page == 3 && unlocked < 4 => {
                if let Some(id) = commits.keys().nth(choice) {
                    if !selected.remove(id) {
                        selected.insert(*id);
                    }
                }
            }
            KeyCode::Enter => {
                status.clear();
                match page {
                    0 => {
                        let parsed = n.parse::<u16>().ok().zip(k.parse::<u16>().ok());
                        match parsed.map(|(n, k)| generate_demo_dkg(n, k)) {
                            Some(Ok((ks, p))) => {
                                registry_dir = tempfile::tempdir()?;
                                for (id, key) in &ks {
                                    initialize_nonce_registry(
                                        &registry_dir.path().join(hex(&id.serialize())),
                                        key,
                                    )?;
                                }
                                keys = ks;
                                public = Some(p);
                                page = 1;
                                unlocked = 1;
                            }
                            Some(Err(e)) => status = e.to_string(),
                            None => status = "Enter n and k".into(),
                        }
                    }
                    1 => {
                        page = 2;
                        unlocked = unlocked.max(2);
                    }
                    2 => {
                        if unlocked >= 3 {
                            page = 3;
                        } else {
                            let mut error = None;
                            for (id, key) in &keys {
                                match commit_persistent(
                                    key,
                                    &mut FallibleOsRng,
                                    &registry_dir.path().join(hex(&id.serialize())),
                                ) {
                                    Ok((n, c)) => {
                                        nonces.insert(*id, n);
                                        commits.insert(*id, c);
                                    }
                                    Err(e) => {
                                        error = Some(e.to_string());
                                        break;
                                    }
                                }
                            }
                            if let Some(e) = error {
                                status = e;
                            } else {
                                page = 3;
                                unlocked = 3;
                            }
                        }
                    }
                    3 => {
                        if unlocked >= 4 {
                            page = 4;
                        } else if selected.len() != k.parse::<usize>()? {
                            status = format!("Select exactly {k} participants");
                        } else {
                            let cm = selected.iter().map(|id| (*id, commits[id])).collect();
                            let p = SigningPackage::new(cm, message.as_bytes());
                            let mut err = None;
                            for id in &selected {
                                if let Some(n) = nonces.remove(id) {
                                    match sign(&p, n, &keys[id]) {
                                        Ok(s) => {
                                            shares.insert(*id, s);
                                        }
                                        Err(e) => {
                                            err = Some(e.to_string());
                                            break;
                                        }
                                    }
                                }
                            }
                            if let Some(e) = err {
                                status = e;
                            } else {
                                let mut fewer = shares.clone();
                                if let Some(id) = fewer.keys().next().copied() {
                                    fewer.remove(&id);
                                }
                                let pk = public.as_ref().ok_or("public key missing")?;
                                insufficient_result = format!(
                                    "k−1 aggregation: {}",
                                    match aggregate(&p, fewer, pk) {
                                        Err(e) => e.to_string(),
                                        Ok(_) => "UNEXPECTED SUCCESS".into(),
                                    }
                                );
                                match aggregate(&p, shares.clone(), pk) {
                                    Ok(s) => {
                                        sig = Some(s);
                                        page = 4;
                                        unlocked = 4;
                                    }
                                    Err(e) => status = e.to_string(),
                                }
                            }
                        }
                    }
                    4 => {
                        page = 5;
                        unlocked = unlocked.max(5);
                    }
                    5 => {
                        let pk = public.as_ref().ok_or("public key missing")?;
                        results = match verify(
                            message.as_bytes(),
                            sig.as_ref().ok_or("signature missing")?,
                            pk.verifying_key(),
                        ) {
                            Ok(()) => "VALID".into(),
                            Err(e) => format!("INVALID: {e}"),
                        };
                        page = 6;
                        unlocked = 6;
                    }
                    _ => {}
                }
                top = 0;
            }
            _ => {}
        }
    }
    Ok(())
}

// Single-process demo of the DKG message flow; not a deployment protocol.
fn generate_demo_dkg(
    n: u16,
    k: u16,
) -> Result<(BTreeMap<Identifier, KeyPackage>, PublicKeyPackage), FrostError> {
    let mut round1 = BTreeMap::new();
    let mut states = BTreeMap::new();
    if !(2..=255).contains(&n) || k < 2 || k > n {
        return Err(FrostError::InvalidParameters);
    }
    for i in 1..=n {
        let id = Identifier::try_from(i)?;
        let (s, p) = dkg_part1(id, n, k, &mut FallibleOsRng)?;
        states.insert(id, s);
        round1.insert(id, p);
    }
    let mut states2 = BTreeMap::new();
    let mut messages = BTreeMap::new();
    for (id, s) in states {
        let others = round1
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p.clone()))
            .collect();
        let (s, m) = dkg_part2(s, &others)?;
        states2.insert(id, s);
        messages.insert(id, m);
    }
    let mut keys = BTreeMap::new();
    let mut public = None;
    for (id, s) in states2 {
        let r1 = round1
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, p)| (*i, p.clone()))
            .collect();
        let r2 = messages
            .iter()
            .filter(|(i, _)| **i != id)
            .map(|(i, m)| {
                m.get(&id)
                    .cloned()
                    .map(|p| (*i, p))
                    .ok_or(FrostError::InvalidSignerSet)
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let (key, p) = dkg_part3(s, &r1, &r2)?;
        if public.as_ref().is_some_and(|x| x != &p) {
            return Err(FrostError::InvalidSignerSet);
        }
        public = Some(p);
        keys.insert(id, key);
    }
    Ok((keys, public.ok_or(FrostError::InvalidParameters)?))
}
