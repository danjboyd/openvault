//! vaultd: the vault server.
//!
//! ```text
//! vaultd init  -d DIR -k K -n N -s NAME[,NAME...] [-a ADMIN=SPKI.der ...] [-o OUTDIR [-C NAMES] [-S NAMES]]
//! vaultd recover -d DIR -b BUNDLE -s NAME[,NAME...] [-A COLLECTOR_LOG] [-o OUTDIR [-C NAMES] [-S NAMES]]
//! vaultd rotate-master -d DIR
//! vaultd serve -d DIR -l ADDR:PORT [-L HOST:PORT | -N] [-R HOST:PORT | --standby] [-u USER] [-g] [-D]
//! ```
//!
//! `init` runs the key ceremony, prints one share per line (hand each to its
//! holder, then clear the terminal), and issues the first admin
//! certificates into OUTDIR. Like `serve`, it refuses to run if it cannot
//! lock memory, unless `-D` is given.
//!
//! `serve` runs the privilege-separated daemon (`vaultd::privsep`): a parent
//! and store, keeper and frontend children, each hardened and sandboxed. It
//! starts sealed and waits for `vaultctl unseal`. Every process refuses to
//! run if it cannot lock memory or has no sandbox (`-D`, development only,
//! continues with a warning). `-g` enables break-glass admin reads of
//! secret values (`vaultctl get`), off by default.

use std::path::PathBuf;
use std::process::ExitCode;
use vaultd::privsep::{self, now};
use vaultd::service::{self, CA_CERT, ServiceError};
use vaultd::store::StoreError;

fn usage() -> ExitCode {
    eprintln!(
        "usage: vaultd init -d DIR -k K -n N -s NAME[,NAME...] [-a ADMIN=SPKI.der ...] [-o OUTDIR [-C COLLECTOR[,NAME...]] [-S STANDBY[,NAME...]]]\n       vaultd recover -d DIR -b BUNDLE -s NAME[,NAME...] [-A COLLECTOR_LOG] [-o OUTDIR [-C COLLECTOR[,NAME...]] [-S STANDBY[,NAME...]]]\n       vaultd rotate-master -d DIR [-D]\n       vaultd serve -d DIR -l ADDR:PORT [-L COLLECTOR:PORT | -N] [-R STANDBY:PORT | --standby] [-u USER] [-g] [-D]"
    );
    ExitCode::from(2)
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(
        String::with_capacity(b.len().saturating_mul(2)),
        |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        },
    )
}

#[derive(Default)]
struct Opts {
    dir: Option<PathBuf>,
    k: Option<u8>,
    n: Option<u8>,
    names: Vec<String>,
    admins: Vec<(String, PathBuf)>,
    out: Option<PathBuf>,
    listen: Option<String>,
    collector: Option<String>,
    collector_names: Vec<String>,
    standby_names: Vec<String>,
    node: privsep::Node,
    dev: bool,
    admin_get: bool,
    no_witness: bool,
    hsm_sim: Option<PathBuf>,
    restart_every: Option<u64>,
    bundle: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    user: Option<String>,
    child_user: Option<(u32, u32)>,
}

impl Opts {
    fn serve(&self) -> privsep::ServeOpts {
        privsep::ServeOpts {
            dev: self.dev,
            admin_get: self.admin_get,
            collector: self.collector.clone(),
            no_witness: self.no_witness,
            node: self.node.clone(),
            hsm_sim: self.hsm_sim.clone(),
            restart_every: self.restart_every,
            user: self.child_user,
        }
    }
}

fn parse(args: &[String]) -> Option<Opts> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "-D" {
            o.dev = true;
            continue;
        }
        if flag == "-g" {
            o.admin_get = true;
            continue;
        }
        if flag == "-N" {
            o.no_witness = true;
            continue;
        }
        if flag == "--standby" {
            if o.node != privsep::Node::Alone {
                return None;
            }
            o.node = privsep::Node::Standby;
            continue;
        }
        let val = it.next()?;
        match flag.as_str() {
            "-d" => o.dir = Some(PathBuf::from(val)),
            "-k" => o.k = Some(val.parse().ok()?),
            "-n" => o.n = Some(val.parse().ok()?),
            "-s" => o
                .names
                .extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_owned)),
            "-a" => {
                let (name, path) = val.split_once('=')?;
                o.admins.push((name.to_owned(), PathBuf::from(path)));
            }
            "-o" => o.out = Some(PathBuf::from(val)),
            "-H" => o.hsm_sim = Some(PathBuf::from(val)),
            "-T" => o.restart_every = Some(val.parse().ok()?),
            "-b" => o.bundle = Some(PathBuf::from(val)),
            "-A" => o.audit_log = Some(PathBuf::from(val)),
            "-u" => o.user = Some(val.clone()),
            "-U" => {
                let (u, g) = val.split_once(':')?;
                o.child_user = Some((u.parse().ok()?, g.parse().ok()?));
            }
            "-l" => o.listen = Some(val.clone()),
            "-L" => o.collector = Some(val.clone()),
            "-C" => o
                .collector_names
                .extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_owned)),
            "-S" => o
                .standby_names
                .extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_owned)),
            "-R" if o.node == privsep::Node::Alone => {
                o.node = privsep::Node::Primary(val.clone());
            }
            _ => return None,
        }
    }
    Some(o)
}

/// Write a new file readable by its owner only.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The key ceremony: plain, or with a simulated HSM (`-H`, M8,
/// development only: MK in a file, the PIN from `OPENVAULT_HSM_PIN`).
fn ceremony(
    o: &Opts,
    dir: &std::path::Path,
    k: u8,
    n: u8,
    t: u64,
) -> Result<(Vec<memlock::LockedBuf>, service::Vault), String> {
    let Some(path) = &o.hsm_sim else {
        return service::initialise(dir, k, n, t, &o.names).map_err(|e| e.to_string());
    };
    if !o.dev {
        return Err("-H (a simulated HSM) needs -D".into());
    }
    let pin = zeroize::Zeroizing::new(
        std::env::var("OPENVAULT_HSM_PIN")
            .map_err(|_| "init -H needs the PIN in OPENVAULT_HSM_PIN")?
            .into_bytes(),
    );
    let mut sim = vaultd::hsm::Simulated::default();
    let made = service::initialise_hsm(dir, k, n, t, &o.names, &mut sim, &pin)
        .map_err(|e| e.to_string())?;
    sim.save(path)?;
    eprintln!(
        "vaultd: WARNING: simulated HSM in {}: development only, MK is in that file",
        path.display()
    );
    Ok(made)
}

/// The logger's and node certificates in `dir`, and OUTDIR's files
/// (CA and pinned keys, collector and standby certificates): shared by
/// `init` and `recover`.
fn machine_files(
    o: &Opts,
    dir: &std::path::Path,
    vault: &mut service::Vault,
    t: u64,
) -> Result<(), String> {
    if !o.collector_names.is_empty() && o.out.is_none() {
        return Err("-C needs -o: the collector's key and certificate go there".into());
    }
    if !o.standby_names.is_empty() && o.out.is_none() {
        return Err("-S needs -o: the standby's key and certificate go there".into());
    }
    // The logger's client certificate, for shipping to a collector (N45).
    let lk = vault
        .issue_logger(t)
        .map_err(|e| format!("logger certificate: {e}"))?;
    write_private(&dir.join(service::LOGGER_KEY), &lk.key_pkcs8)?;
    write_private(&dir.join(service::LOGGER_CERT), &lk.cert_der)?;
    // With a standby (M6 piece 3): the primary's node certificate, here.
    if !o.standby_names.is_empty() {
        let nk = vault
            .issue_node(t)
            .map_err(|e| format!("node certificate: {e}"))?;
        write_private(&dir.join(service::NODE_KEY), &nk.key_pkcs8)?;
        write_private(&dir.join(service::NODE_CERT), &nk.cert_der)?;
    }
    let Some(out) = &o.out else {
        return Ok(());
    };
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    std::fs::copy(dir.join(CA_CERT), out.join(CA_CERT)).map_err(|e| e.to_string())?;
    for f in [vaultd::adminseal::KEEPER_PUB, vaultd::audit::AUDIT_PUB] {
        std::fs::copy(dir.join(f), out.join(f)).map_err(|e| e.to_string())?;
    }
    if !o.collector_names.is_empty() {
        let ck = vault
            .issue_collector(&o.collector_names, t)
            .map_err(|e| format!("collector certificate: {e}"))?;
        write_private(&out.join(service::COLLECT_KEY), &ck.key_pkcs8)?;
        write_private(&out.join(service::COLLECT_CERT), &ck.cert_der)?;
    }
    // The standby's server certificate: installed there as its tls.crt
    // and tls.key (vaultd(8), init -S).
    if !o.standby_names.is_empty() {
        let sk = vault
            .issue_collector(&o.standby_names, t)
            .map_err(|e| format!("standby certificate: {e}"))?;
        write_private(&out.join(service::STANDBY_KEY), &sk.key_pkcs8)?;
        write_private(&out.join(service::STANDBY_CERT), &sk.cert_der)?;
        // Its own node certificate, for after a takeover (re-seeding).
        let snk = vault
            .issue_node(t)
            .map_err(|e| format!("standby node certificate: {e}"))?;
        write_private(&out.join(service::STANDBY_NODE_KEY), &snk.key_pkcs8)?;
        write_private(&out.join(service::STANDBY_NODE_CERT), &snk.cert_der)?;
    }
    Ok(())
}

/// `recover`: rebuild a vault from a backup bundle on a new machine, at
/// its console, with k shares typed one per line (N62).
fn recover(o: &Opts) -> Result<(), String> {
    let (Some(dir), Some(bundle)) = (&o.dir, &o.bundle) else {
        return Err("recover needs -d and -b".into());
    };
    if o.names.is_empty() {
        return Err("recover needs -s with the server's DNS names or IP addresses".into());
    }
    if o.hsm_sim.is_some() || !o.admins.is_empty() || o.k.is_some() || o.n.is_some() {
        return Err(
            "recover takes no -H, -a, -k or -n: the admins and shares are the backup's".into(),
        );
    }
    if (!o.collector_names.is_empty() || !o.standby_names.is_empty()) && o.out.is_none() {
        return Err("-C and -S need -o: their keys and certificates go there".into());
    }
    let bytes = std::fs::read(bundle).map_err(|e| format!("{}: {e}", bundle.display()))?;
    let log = o
        .audit_log
        .as_ref()
        .map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display())))
        .transpose()?;
    let _lock = if dir.exists() {
        Some(privsep::lock_dir(dir)?)
    } else {
        None
    };
    // Before anyone types a share.
    vaultd::recover::check_bundle(&bytes).map_err(|_| {
        format!(
            "{}: the backup is damaged (it fails its own checks); nothing was written. \
             Use an older bundle (docs/runbooks/restore.md)",
            bundle.display()
        )
    })?;
    // The shares rebuild RK, which opens MK: no core dumps, no swap.
    privsep::harden("recover", o.dev)?;
    let mut sealed = read_shares()?;
    let t = now();
    let mut r = vaultd::recover::recover(dir, &bytes, log.as_deref(), &mut sealed, t, &o.names)
        .map_err(|e| match e {
            // The bundle passed its own checks above, so with -A this is
            // the collector's log.
            ServiceError::Store(StoreError::Corrupt) if o.audit_log.is_some() => {
                "recover: the collector's log doesn't verify against this backup, or is older \
                 than it; nothing was written. Use a newer copy of the collector's log, or \
                 recover without -A (the audit chain then starts afresh)"
                    .to_string()
            }
            _ => format!("recover: {e}"),
        })?;
    machine_files(o, dir, &mut r.vault, t)?;
    println!(
        "vault recovered in {} from backup root {}, as root {}.",
        dir.display(),
        r.from_counter,
        r.root_counter
    );
    if o.audit_log.is_some() {
        println!(
            "The audit chain continues: {} entries carried over.",
            r.audit_entries
        );
    } else {
        println!(
            "No collector log given: a fresh audit chain. A collector that holds the old one will refuse it."
        );
    }
    println!(
        "Give admins the new keeper.pub{}; agents and admin certificates are unchanged.",
        o.out
            .as_ref()
            .map(|d| format!(" (in {})", d.display()))
            .unwrap_or_default()
    );
    Ok(())
}

/// Read shares from standard input, one per line in hex, until the
/// threshold is held (the offline ceremonies).
fn read_shares() -> Result<vaultd::keeper::Sealed, String> {
    let mut sealed = vaultd::keeper::Sealed::new();
    let stdin = std::io::stdin();
    let mut line = zeroize::Zeroizing::new(String::new());
    loop {
        eprint!("share: ");
        line.clear();
        if std::io::BufRead::read_line(&mut stdin.lock(), &mut line).map_err(|e| e.to_string())?
            == 0
        {
            return Err("not enough shares".into());
        }
        let Some(share) = unhex(line.trim()) else {
            eprintln!("vaultd: not a share (hex); type it again");
            continue;
        };
        match sealed.submit(&share) {
            Ok(vaultd::keeper::Progress::Ready) => break,
            Ok(vaultd::keeper::Progress::NeedMore { have, need }) => {
                eprintln!("vaultd: {have} of {need} shares");
            }
            Err(_) => eprintln!("vaultd: not a valid share; type it again"),
        }
    }
    Ok(sealed)
}

/// `rotate-master`: a new master key for the stopped vault in DIR, with k
/// shares typed at its console (N65).
fn rotate_master(o: &Opts) -> Result<(), String> {
    let Some(dir) = &o.dir else {
        return Err("rotate-master needs -d".into());
    };
    let _lock = privsep::lock_dir(dir)?;
    // The shares rebuild RK and both master keys pass through: no core
    // dumps, no swap.
    privsep::harden("rotate-master", o.dev)?;
    let mut sealed = read_shares()?;
    let r = vaultd::rotate::rotate_master(dir, &mut sealed, now()).map_err(|e| match e {
        service::ServiceError::Policy => {
            "this vault has an HSM (keys.hsm): rotating its master key needs the device; not built"
                .to_owned()
        }
        e => format!("rotate-master: {e}"),
    })?;
    println!(
        "master key rotated in {}: {} values sealed again, {} tombstones kept; root {}.",
        dir.display(),
        r.values,
        r.tombstones,
        r.root_counter
    );
    match r.backup {
        Some(c) => println!("A backup under the new key: backup root {c}."),
        None => println!("No backup was written: run vaultctl backup now once it is up."),
    }
    println!(
        "Shares, admin and host certificates and keeper.pub are unchanged. A standby must be\nre-seeded from this vault. Older backups still open with the old key (and the shares)."
    );
    Ok(())
}

/// Decode a hex share.
fn unhex(s: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(s.len() / 2));
    for pair in s.as_bytes().chunks(2) {
        let txt = core::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(txt, 16).ok()?);
    }
    Some(out)
}

fn init(o: &Opts) -> Result<(), String> {
    let (Some(dir), Some(k), Some(n)) = (&o.dir, o.k, o.n) else {
        return Err("init needs -d, -k and -n".into());
    };
    if o.names.is_empty() {
        return Err("init needs -s with the server's DNS names or IP addresses".into());
    }
    if !o.admins.is_empty() && o.out.is_none() {
        return Err("-a needs -o OUTDIR for the admin certificates".into());
    }
    // Two-person operations tell admins apart by name and key (N23, N24).
    let mut seen = std::collections::BTreeSet::new();
    if let Some((dup, _)) = o.admins.iter().find(|(name, _)| !seen.insert(name)) {
        return Err(format!("admin name {dup:?} given twice"));
    }
    if o.admins.len() == 1 {
        eprintln!(
            "vaultd: WARNING: one admin; delete and policy push need a second, different admin"
        );
    }
    let spkis = o
        .admins
        .iter()
        .map(|(name, p)| {
            std::fs::read(p)
                .map(|b| (name, b))
                .map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    // ... and by key: one key under two names would be one person.
    let mut keys = std::collections::BTreeSet::new();
    if let Some((dup, _)) = spkis.iter().find(|(_, b)| !keys.insert(b.clone())) {
        return Err(format!("admin {dup:?} has the same key as another admin"));
    }
    // The ceremony holds RK, MK and the shares: no core dumps, no swap.
    privsep::harden("init", o.dev)?;
    let t = now();
    if !o.collector_names.is_empty() && o.out.is_none() {
        return Err("init -C needs -o: the collector's key and certificate go there".into());
    }
    if !o.standby_names.is_empty() && o.out.is_none() {
        return Err("init -S needs -o: the standby's key and certificate go there".into());
    }
    let (shares, mut vault) = ceremony(o, dir, k, n, t)?;
    machine_files(o, dir, &mut vault, t)?;
    if let Some(out) = &o.out {
        let mut listed = Vec::new();
        for (name, spki) in &spkis {
            let cert = vault
                .issue_admin(name, spki, t)
                .map_err(|e| format!("admin {name}: {e}"))?;
            std::fs::write(out.join(format!("{name}.crt")), &cert).map_err(|e| e.to_string())?;
            listed.push(((*name).clone(), cert));
        }
        // The allowlist: only these certificates act as admins (N24).
        if !listed.is_empty() {
            vaultd::admins::create(&mut vault, &listed, t).map_err(|e| e.to_string())?;
        }
    }
    println!(
        "vault initialised in {}; {k} of {n} shares unseal it.",
        dir.display()
    );
    println!("Give each line to a different holder, then clear this terminal:");
    for (i, s) in shares.iter().enumerate() {
        let line = zeroize::Zeroizing::new(hex(s.as_slice()));
        println!("share {}: {}", i.saturating_add(1), line.as_str());
    }
    Ok(())
}

fn serve(o: &Opts) -> Result<(), String> {
    let (Some(dir), Some(listen)) = (&o.dir, &o.listen) else {
        return Err("serve needs -d and -l".into());
    };
    // Refused here, not only in the keeper (which would crash-loop).
    if !o.dev && (o.hsm_sim.is_some() || o.restart_every.is_some()) {
        return Err("-H and -T are for development only: they need -D".into());
    }
    let mut so = o.serve();
    so.user = serve_user(o)?;
    privsep::run_parent(dir, listen, &so)
}

/// The children's unprivileged user (N64): `-u`, or the default
/// ([`privsep::resolve_user`]).
fn serve_user(o: &Opts) -> Result<Option<(u32, u32)>, String> {
    privsep::resolve_user("vaultd", "the children", o.user.as_deref(), o.dev)
}

/// Internal: run one child role (started by the parent, not by operators).
fn role(name: &str, o: &Opts) -> Result<(), String> {
    if let Some((uid, gid)) = o.child_user {
        privsep::set_child_user(uid, gid);
    }
    match (name, &o.dir) {
        ("store", Some(dir)) => privsep::run_store(dir, o.dev),
        ("keeper", _) => privsep::run_keeper(&o.serve()),
        ("attest", _) => privsep::run_attest(o.dev),
        ("policy", _) => privsep::run_policy(o.dev),
        ("logger", Some(dir)) => privsep::run_logger(dir, o.dev, o.collector.as_deref()),
        ("frontend", Some(dir)) => privsep::run_frontend(dir, o.dev),
        ("replica", Some(dir)) => match &o.node {
            privsep::Node::Primary(r) => privsep::run_replica(dir, o.dev, r),
            _ => Err("replica needs -R".into()),
        },
        _ => Err(format!("unknown role {name}")),
    }
}

pub(crate) fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        return usage();
    };
    let (cmd, rest) = match (cmd.as_str(), rest.split_first()) {
        ("role", Some((r, tail))) => (format!("role:{r}"), tail),
        _ => (cmd.clone(), rest),
    };
    let Some(opts) = parse(rest) else {
        return usage();
    };
    let r = match cmd.as_str() {
        "init" => init(&opts),
        "recover" => recover(&opts),
        "rotate-master" => rotate_master(&opts),
        "serve" => serve(&opts),
        c => match c.strip_prefix("role:") {
            Some(name) => role(name, &opts),
            None => return usage(),
        },
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vaultd: {e}");
            ExitCode::FAILURE
        }
    }
}
