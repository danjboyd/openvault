//! vaultctl: the admin client (spec § Admin interface).
//!
//! ```text
//! vaultctl keygen OUTPREFIX            # writes OUTPREFIX.key (0600) and OUTPREFIX.spki
//! vaultctl [conn] status
//! vaultctl [conn] unseal               # reads one share (hex) from stdin
//! vaultctl [conn] put NAME             # reads the value from stdin
//! vaultctl [conn] get NAME [VERSION]   # break-glass (-g), two-person: prints an op ID
//! vaultctl [conn] get --op OPID NAME   # once approved, the asking admin reads it
//! vaultctl [conn] delete NAME          # two-person: prints an operation ID
//! vaultctl [conn] list [PREFIX]
//! vaultctl [conn] rotate NAME          # like put; agents drop cached copies
//! vaultctl [conn] enroll HOST [T1|T2|T3]   # prints the enrollment ID and one-time code
//! vaultctl [conn] pending              # hosts waiting for approval
//! vaultctl [conn] enroll approve ID FINGERPRINT HOST [T1|T2|T3]
//!                                       # fingerprint as the host printed it;
//!                                       # HOST and tier as you enrolled it
//! vaultctl [conn] revoke ID
//! vaultctl [conn] policy FILE          # push a policy file (two-person, signed)
//! vaultctl [conn] ops                  # operations waiting for a second admin
//! vaultctl [conn] approve [-y] OPID    # review and approve one (a different admin)
//! vaultctl [conn] cancel OPID          # withdraw one of your own pending operations
//! vaultctl [conn] admin list           # listed admins and certificate fingerprints
//! vaultctl [conn] admin cert NAME      # print NAME's certificate (DER) to stdout
//! vaultctl [conn] admin add NAME SPKI  # two-person; SPKI from `vaultctl keygen`
//! vaultctl [conn] admin remove NAME    # two-person; at least two admins must remain
//! vaultctl [conn] ekca FILE            # push the trusted EK CA bundle (PEM, signed)
//!
//! conn: -H HOST:PORT -N SERVERNAME -c CA.crt -C ADMIN.crt -K ADMIN.key
//!       -P KEEPER.pub
//!       (or OPENVAULT_ADDR, OPENVAULT_NAME, OPENVAULT_CA, OPENVAULT_CERT,
//!        OPENVAULT_KEY, OPENVAULT_KEEPER; keeper.pub defaults to the file
//!        next to the CA certificate)
//! ```
//!
//! Values, shares and break-glass replies are sealed end to end to the
//! keeper's pinned keys, so the vault's TLS frontend never sees them
//! (`vaultd::adminseal`, DECISIONS N26).
//!
//! The admin key is a software P-256 key; a YubiKey PIV back end changes
//! only where the key lives ([`signer`], M3 step 7).

use proto::SecretName;
mod signer;

use proto::vault::{
    AdminAdminAdd, AdminAdminRemove, AdminApproveOp, AdminAuditTail, AdminById, AdminCancelOp,
    AdminDelete, AdminEkcaPush, AdminEnrollApproval, AdminEnrollBegin, AdminGet, AdminList,
    AdminOpGet, AdminPolicyPush, AdminRestore, AdminSimple, AdminUnsealWithout, Tier, VaultMsg,
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use vaultd::adminseal::{self, KeeperPub};
use vaultd::tls::Client;
use zeroize::Zeroizing;

fn usage() -> ExitCode {
    eprintln!(
        "usage: vaultctl keygen OUTPREFIX\n       vaultctl [-H addr] [-N name] [-c ca] [-C cert] [-K key] [-P keeper.pub] status|unseal|unseal --pin|unseal --without-witnesses|put NAME|rotate NAME|get NAME [VERSION]|get --op OPID NAME|delete NAME|list [PREFIX]|enroll HOST [TIER]|pending|enroll approve ID FINGERPRINT HOST [TIER]|revoke ID|promote|policy FILE|ekca FILE|ops|approve [-y] OPID|cancel OPID|admin list|admin cert NAME|admin add NAME SPKI|admin remove NAME|audit tail [N]|audit verify|audit check LOG|backup now|backup verify|restore --allow-rollback COUNTER"
    );
    ExitCode::from(2)
}

fn rid() -> [u8; 16] {
    crypto::rng::array()
}

fn unhex(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2));
    for [h, l] in s.as_bytes().as_chunks::<2>().0 {
        let hi = char::from(*h).to_digit(16)?;
        let lo = char::from(*l).to_digit(16)?;
        out.push(u8::try_from(hi.checked_mul(16)?.checked_add(lo)?).ok()?);
    }
    Some(out)
}

fn hex(b: &[u8]) -> Zeroizing<String> {
    use core::fmt::Write as _;
    let mut s = Zeroizing::new(String::with_capacity(b.len().saturating_mul(2)));
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn read_stdin() -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(
            u64::try_from(proto::MAX_SECRET)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > proto::MAX_SECRET {
        return Err("value too large".into());
    }
    Ok(buf)
}

fn keygen(prefix: &str) -> Result<(), String> {
    let (key, spki) = vaultd::pki::generate_admin_key().map_err(|e| e.to_string())?;
    let key_path = format!("{prefix}.key");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(&key_path)
        .and_then(|mut f| f.write_all(&key))
        .map_err(|e| format!("{key_path}: {e}"))?;
    std::fs::write(format!("{prefix}.spki"), spki).map_err(|e| e.to_string())?;
    println!("wrote {key_path} (keep private) and {prefix}.spki (give to the vault operator)");
    Ok(())
}

struct Conn {
    addr: String,
    name: String,
    ca: String,
    cert: String,
    key: String,
    keeper: String,
}

impl Conn {
    /// The pinned keeper keys: `-P`, or `keeper.pub` next to the CA.
    fn keeper(&self) -> Result<KeeperPub, String> {
        let path = if self.keeper.is_empty() {
            if self.ca.is_empty() {
                return Err("no keeper.pub: give -P or -c (it is read next to the CA)".into());
            }
            std::path::Path::new(&self.ca).with_file_name(vaultd::adminseal::KEEPER_PUB)
        } else {
            std::path::PathBuf::from(&self.keeper)
        };
        let b = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        KeeperPub::decode(&b).map_err(|_| format!("{}: not a keeper.pub file", path.display()))
    }
}

/// Calls that check the keeper's receipt on every `ADMIN_OK` (N26).
trait Checked {
    fn call_checked(&mut self, c: &Conn, req: &VaultMsg) -> Result<VaultMsg, String>;
}

impl Checked for Client {
    fn call_checked(&mut self, c: &Conn, req: &VaultMsg) -> Result<VaultMsg, String> {
        let mut reply = self.call(req).map_err(|e| e.to_string())?;
        let Some(receipt) = adminseal::receipt_mut(&mut reply).map(|r| r.is_empty()) else {
            // Lists and errors carry no receipt (DECISIONS N26).
            return Ok(reply);
        };
        // A sealed keeper has no signing key yet: its status is unconfirmed.
        let sealed_status = matches!(&reply, VaultMsg::AdminStatusInfo(s) if s.sealed);
        if receipt && sealed_status {
            return Ok(reply);
        }
        if !adminseal::receipt_valid(&c.keeper()?.root, req, &reply) {
            return Err(
                "the reply has no valid keeper receipt: treat the operation as not done".into(),
            );
        }
        Ok(reply)
    }
}

/// A `put` or `rotate`: the value sealed to the keeper, the request signed.
fn sealed_put(c: &Conn, name: SecretName, rotate: bool) -> Result<VaultMsg, String> {
    let k = c.keeper()?;
    let req = adminseal::put_message(&k, rid(), name, &read_stdin()?, now()?, rotate)
        .map_err(|e| e.to_string())?;
    signed(c, req)
}

/// Sign a one-admin request (`put`, `rotate`, `enroll`, `revoke`) with this
/// admin's key, so the frontend can't make one up (N26).
fn signed(c: &Conn, mut req: VaultMsg) -> Result<VaultMsg, String> {
    adminseal::sign_request(&mut req, |label, msg| sign(c, label, msg).map_err(Error))
        .map_err(|Error(e)| e)?;
    Ok(req)
}

/// The commands that are a request ID and nothing else.
fn simple(args: &[String]) -> Option<VaultMsg> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let m = AdminSimple { request_id: rid() };
    Some(match words.as_slice() {
        ["status"] => VaultMsg::AdminStatus(m),
        ["pending"] => VaultMsg::AdminEnrollPending(m),
        ["ops"] => VaultMsg::AdminOpsPending(m),
        ["audit", "verify"] => VaultMsg::AdminAuditVerify(m),
        ["backup", "now"] => VaultMsg::AdminBackupNow(m),
        ["backup", "verify"] => VaultMsg::AdminBackupVerify(m),
        _ => return None,
    })
}

/// A signed one-admin request that names an ID (`revoke`, `promote`).
fn signed_by_id(
    c: &Conn,
    kind: fn(AdminById) -> VaultMsg,
    id: [u8; 16],
) -> Result<VaultMsg, String> {
    signed(
        c,
        kind(AdminById {
            request_id: rid(),
            id,
            issued_at: now()?,
            auth: adminseal::unsigned(),
        }),
    )
}

/// A `String` error that a crypto error converts into.
struct Error(String);

impl From<crypto::Error> for Error {
    fn from(e: crypto::Error) -> Self {
        Self(e.to_string())
    }
}

/// Read a share and seal it to the unseal key with the keeper's current
/// nonce (asked for first, on the same connection).
fn unseal(c: &Conn) -> Result<(), String> {
    let k = c.keeper()?;
    let input = read_stdin()?;
    let text = std::str::from_utf8(&input).map_err(|_| "share is not hex")?;
    // Shares are copied by hand onto cards, often in groups: ignore spaces
    // and line breaks.
    let compact: Zeroizing<String> =
        Zeroizing::new(text.chars().filter(|ch| !ch.is_whitespace()).collect());
    let share = unhex(&compact).ok_or("share is not hex")?;
    let mut client = connect(c)?;
    let status =
        client.call_checked(c, &VaultMsg::AdminStatus(AdminSimple { request_id: rid() }))?;
    let nonce = match status {
        VaultMsg::AdminStatusInfo(s) if s.sealed => s.unseal_nonce,
        VaultMsg::AdminStatusInfo(_) => return show(status),
        other => return show(other),
    };
    let m = adminseal::unseal_message(&k, rid(), &nonce, &share).map_err(|e| e.to_string())?;
    let reply = client.call_checked(c, &VaultMsg::AdminUnseal(m))?;
    show(reply)
}

/// Unseal with the HSM PIN (`hsm-pin`, M8): read it from standard input
/// (one line), seal it to the keeper's unseal key, send it.
fn unseal_pin(c: &Conn) -> Result<(), String> {
    let k = c.keeper()?;
    let input = read_stdin()?;
    let pin = input.strip_suffix(b"\n").unwrap_or(&input);
    if pin.is_empty() {
        return Err("no PIN on standard input".into());
    }
    let mut client = connect(c)?;
    let status =
        client.call_checked(c, &VaultMsg::AdminStatus(AdminSimple { request_id: rid() }))?;
    let nonce = match status {
        VaultMsg::AdminStatusInfo(s) if s.sealed => s.unseal_nonce,
        other => return show(other),
    };
    let m = adminseal::unseal_pin_message(&k, rid(), &nonce, pin).map_err(|e| e.to_string())?;
    show(client.call_checked(c, &VaultMsg::AdminUnseal(m))?)
}

/// This admin's approval of the next unseal with no rollback witness
/// reachable (N40): for the root counter the sealed vault reports now.
/// A second admin must approve too; then the shares unseal it.
fn unseal_without(c: &Conn) -> Result<(), String> {
    let mut client = connect(c)?;
    let status =
        client.call_checked(c, &VaultMsg::AdminStatus(AdminSimple { request_id: rid() }))?;
    let counter = match status {
        VaultMsg::AdminStatusInfo(s) if s.sealed => s.counter,
        VaultMsg::AdminStatusInfo(_) => return Err("the vault is not sealed".into()),
        other => return show(other),
    };
    eprintln!(
        "approving one unseal of root {counter} with no rollback witness reachable: \
         if a witness later shows a newer root, the vault halts"
    );
    let req = signed(
        c,
        VaultMsg::AdminUnsealWithout(AdminUnsealWithout {
            request_id: rid(),
            counter,
            issued_at: now()?,
            auth: adminseal::unsigned(),
        }),
    )?;
    show(client.call_checked(c, &req)?)
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn connect(c: &Conn) -> Result<Client, String> {
    let ca = std::fs::read(&c.ca).map_err(|e| format!("{}: {e}", c.ca))?;
    let signer = signer::open(&c.key, &c.cert)?;
    let tcp = TcpStream::connect(&c.addr).map_err(|e| format!("{}: {e}", c.addr))?;
    signer.connect(&ca, tcp, &c.name)
}

/// What a vault error code means, for people.
fn error_text(code: proto::vault::ErrorCode) -> String {
    use proto::vault::ErrorCode as C;
    let what = match code {
        C::BAD_REQUEST => "bad request",
        C::DENIED => "denied",
        C::NOT_FOUND => "not found",
        C::SEALED => "the vault is sealed",
        C::REVOKED => "revoked",
        C::UNAVAILABLE => {
            "not available (a standby serves no secrets; on a primary, the standby \
             did not confirm the write, which may be in place here all the same: \
             read it back before writing again; see the vault's log)"
        }
        C::INTERNAL => "internal error (see the vault's log)",
        C::NEEDS_APPROVAL => "needs a second admin's approval",
        C::ATTESTATION_FAILED => "attestation failed",
        C::ROLLED_BACK => {
            "unseal refused: a rollback witness has seen a newer database than this \
             vault holds (it was rolled back or replaced; see the vault's log)"
        }
        C::NO_WITNESS => {
            "unseal refused: no rollback witness could be reached (see the vault's log)"
        }
        C::TOO_MANY_PENDING => {
            "you already have the most pending operations the vault allows (8, each \
             waiting up to 24 h): see `vaultctl ops`; another admin approves them, or \
             you cancel one with `vaultctl cancel OPID`"
        }
        C::STALE => {
            "stale request: check this machine's clock; a policy must also be newer than \
             the one in force, and a request already submitted can't be sent again \
             (see `vaultctl ops`)"
        }
        _ => return format!("vault error {}", code.0),
    };
    format!("vault error {}: {what}", code.0)
}

fn show(reply: VaultMsg) -> Result<(), String> {
    match reply {
        VaultMsg::AdminOk(_) => println!("ok"),
        VaultMsg::AdminStatusInfo(s) => println!(
            "{} counter={} last_scrub={}{}{}",
            if s.sealed { "sealed" } else { "unsealed" },
            s.counter,
            s.last_scrub,
            if s.role == proto::vault::NodeRole::Standby {
                " role=standby"
            } else {
                ""
            },
            match s.standby_current {
                None => "",
                Some(true) => " standby=current",
                Some(false) => " standby=behind",
            }
        ),
        VaultMsg::AdminListResult(l) => {
            for e in l.entries {
                println!("{}\t{}", e.name.as_str(), e.latest_version);
            }
        }
        VaultMsg::AdminEnrollCode(c) => {
            // The code goes to the host's operator once; the vault keeps only its hash.
            println!("id\t{}", vaultd::pki::hex16(&c.enrollment_id));
            println!("code\t{}", hex(c.code.expose()).as_str());
            println!("expires\t{}", c.expires_at);
        }
        VaultMsg::AdminEnrollList(l) => {
            for e in l.entries {
                println!(
                    "{}\t{}\tkey {}\tmax {:?}\tevidence {}\t{}",
                    vaultd::pki::hex16(&e.enrollment_id),
                    e.hostname,
                    vaultd::adminsig::short_fingerprint(&e.key_fingerprint),
                    e.max_tier,
                    e.evidence_tier
                        .map_or("none".to_owned(), |t| format!("{t:?}")),
                    e.summary
                );
            }
        }
        VaultMsg::AdminPendingOp(p) => {
            let id = vaultd::pki::hex16(&p.op_id);
            println!("op\t{id}");
            println!("expires\t{}", p.expires_at);
            eprintln!("a second admin must run: vaultctl approve {id}");
        }
        VaultMsg::AdminOpList(l) => {
            for e in &l.entries {
                println!(
                    "{}\tby {}\texpires {}\t{}",
                    vaultd::pki::hex16(&e.op_id),
                    e.requested_by,
                    e.expires_at,
                    e.summary
                );
            }
            // For people, on stderr so scripts reading stdout don't change.
            for line in ops_summary(&l.entries, now()?) {
                eprintln!("{line}");
            }
        }
        VaultMsg::AdminAuditEntries(a) => {
            for e in &a.entries {
                show_audit(e)?;
            }
        }
        VaultMsg::Error(e) => return Err(error_text(e.code)),
        other => return Err(format!("unexpected reply {:?}", other.msg_type())),
    }
    Ok(())
}

/// One `audit tail` entry, or `audit verify`'s result line.
fn show_audit(bytes: &[u8]) -> Result<(), String> {
    use vaultd::audit::{Entry, Stored};
    if let Ok(Some((s, used))) = Stored::decode_prefix(bytes)
        && used == bytes.len()
        && let Ok(e) = Entry::decode(&s.entry)
    {
        println!(
            "{}\t{}\t{}\t{}\t{}{}\t{}\t{}",
            e.seq,
            e.time,
            e.who,
            e.op,
            e.name.as_deref().unwrap_or("-"),
            e.version.map_or_else(String::new, |v| format!("@{v}")),
            e.decision.as_str(),
            if s.sig.is_some() {
                "signed"
            } else {
                "unsigned"
            }
        );
        return Ok(());
    }
    let text = String::from_utf8_lossy(bytes);
    if text.starts_with("FAIL") {
        return Err(format!("audit verify: {text}"));
    }
    println!("{text}");
    Ok(())
}

fn run(args: &[String]) -> Result<Option<()>, String> {
    let mut c = Conn {
        addr: env("OPENVAULT_ADDR"),
        name: env("OPENVAULT_NAME"),
        ca: env("OPENVAULT_CA"),
        cert: env("OPENVAULT_CERT"),
        key: env("OPENVAULT_KEY"),
        keeper: env("OPENVAULT_KEEPER"),
    };
    let mut rest = args;
    while let [flag, val, tail @ ..] = rest {
        let slot = match flag.as_str() {
            "-H" => &mut c.addr,
            "-N" => &mut c.name,
            "-c" => &mut c.ca,
            "-C" => &mut c.cert,
            "-K" => &mut c.key,
            "-P" => &mut c.keeper,
            _ => break,
        };
        val.clone_into(slot);
        rest = tail;
    }
    let name = |s: &String| SecretName::new(s).map_err(|_| format!("bad secret name {s:?}"));
    let req = match rest {
        _ if simple(rest).is_some() => simple(rest).ok_or("unreachable")?,
        [cmd, prefix] if cmd == "keygen" => return keygen(prefix).map(Some),
        [cmd] if cmd == "unseal" => return unseal(&c).map(Some),
        [cmd, flag] if cmd == "unseal" && flag == "--pin" => return unseal_pin(&c).map(Some),
        [cmd, flag] if cmd == "unseal" && flag == "--without-witnesses" => {
            return unseal_without(&c).map(Some);
        }
        [cmd, n] if cmd == "put" => sealed_put(&c, name(n)?, false)?,
        [cmd, flag, id, n] if cmd == "get" && flag == "--op" => {
            return collect(&c, id, &name(n)?).map(Some);
        }
        [cmd, n, rest @ ..] if cmd == "get" && rest.len() <= 1 => {
            let version = match rest.first() {
                Some(v) => Some(v.parse().map_err(|_| "bad version")?),
                None => None,
            };
            get(&c, name(n)?, version)?
        }
        [cmd, n] if cmd == "rotate" => sealed_put(&c, name(n)?, true)?,
        [cmd, host, rest @ ..] if cmd == "enroll" && rest.len() <= 1 => {
            let req = VaultMsg::AdminEnrollBegin(AdminEnrollBegin {
                request_id: rid(),
                hostname: host.clone(),
                max_tier: parse_tier(rest.first())?,
                issued_at: now()?,
                auth: adminseal::unsigned(),
            });
            signed(&c, req)?
        }
        [cmd, sub, id, fp, host, rest @ ..]
            if cmd == "enroll" && sub == "approve" && rest.len() <= 1 =>
        {
            let tier = parse_tier(rest.first())?;
            return approve(&c, id, fp, host, tier).map(Some);
        }
        [cmd, sub, rest @ ..] if cmd == "audit" && sub == "tail" && rest.len() <= 1 => {
            let count = match rest.first() {
                Some(n) => n.parse().map_err(|_| "bad count")?,
                None => 20,
            };
            VaultMsg::AdminAuditTail(AdminAuditTail {
                request_id: rid(),
                count,
            })
        }
        [cmd, sub, log] if cmd == "audit" && sub == "check" => {
            return audit_check(&c, log).map(Some);
        }
        [cmd, sub, rest @ ..] if cmd == "admin" => return admin_cmd(&c, sub, rest).map(Some),
        [cmd, id] if cmd == "approve" => return approve_op(&c, id, false).map(Some),
        [cmd, y, id] if cmd == "approve" && y == "-y" => return approve_op(&c, id, true).map(Some),
        [cmd, id] if cmd == "cancel" => cancel_op(&c, id)?,
        [cmd, id] if cmd == "revoke" => signed_by_id(
            &c,
            VaultMsg::AdminEnrollRevoke,
            vaultd::pki::parse_hex16(id).ok_or("bad enrollment ID")?,
        )?,
        // On an unsealed standby; a second, different admin must run it
        // too (N44).
        [cmd] if cmd == "promote" => signed_by_id(&c, VaultMsg::AdminPromote, [0; 16])?,
        [cmd, file] if cmd == "policy" => policy_push(&c, file)?,
        [cmd, file] if cmd == "ekca" => ekca_push(&c, file)?,
        [cmd, n] if cmd == "delete" => delete(&c, name(n)?)?,
        [cmd, flag, n] if cmd == "restore" && flag == "--allow-rollback" => {
            restore(&c, n.parse().map_err(|_| "bad backup counter")?)?
        }
        [cmd, rest @ ..] if cmd == "list" && rest.len() <= 1 => {
            let prefix = rest.first().cloned().unwrap_or_default();
            return list_all(&c, &prefix).map(Some);
        }
        _ => return Ok(None),
    };
    let mut client = connect(&c)?;
    let reply = client
        .call_checked(&c, &req)
        .map_err(|e| older_vault(&req, e))?;
    show(reply).map(Some)
}

/// Check a copied audit log offline, with `keeper.pub` (the root key) and
/// `audit.pub` from next to the CA (or `-P`'s directory): nothing from the
/// running vault is trusted.
fn audit_check(c: &Conn, log: &str) -> Result<(), String> {
    let root = c.keeper()?.root;
    let dir = if c.keeper.is_empty() {
        &c.ca
    } else {
        &c.keeper
    };
    let path = std::path::Path::new(dir).with_file_name(vaultd::audit::AUDIT_PUB);
    let b = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let audit = crypto::sign::DualPublicKey::decode(&b)
        .map_err(|_| format!("{}: not an audit.pub file", path.display()))?;
    let bytes = std::fs::read(log).map_err(|e| format!("{log}: {e}"))?;
    let (r, torn) = vaultd::audit::verify_file(&bytes, &audit, &root)
        .map_err(|e| format!("{log}: FAIL: {e}"))?;
    println!(
        "ok: {} entries, {} signed, {} not yet covered by a signature, {} roots, last root {}{}{}",
        r.entries,
        r.signed,
        r.unanchored,
        r.roots,
        r.last_root
            .map_or_else(|| "none".to_owned(), |n| n.to_string()),
        if r.elsewhere > 0 {
            format!(
                "; {} root(s) committed while a standby, logged on the old primary",
                r.elsewhere
            )
        } else {
            String::new()
        },
        if torn {
            "; ends in a torn entry (a crash mid-write)"
        } else {
            ""
        }
    );
    Ok(())
}

/// A vault older than 0.0.2 doesn't know `cancel` and hangs up: say so.
fn older_vault(req: &VaultMsg, e: String) -> String {
    if matches!(req, VaultMsg::AdminCancelOp(_)) && e.contains("end of file") {
        format!(
            "{e}: this vault is older than 0.0.2 and has no cancel; a second admin's \
             approval, or the 24 h lapse, clears the operation"
        )
    } else {
        e
    }
}

/// Per requester: how many of the allowed pending operations they hold and
/// when the next one lapses, for `vaultctl ops`.
fn ops_summary(entries: &[proto::vault::PendingOp], now: u64) -> Vec<String> {
    let mut by: std::collections::BTreeMap<&str, (usize, u64)> = std::collections::BTreeMap::new();
    for e in entries {
        let s = by.entry(e.requested_by.as_str()).or_insert((0, u64::MAX));
        s.0 = s.0.saturating_add(1);
        s.1 = s.1.min(e.expires_at);
    }
    let max = vaultd::ops::MAX_PENDING_PER_ADMIN;
    by.into_iter()
        .map(|(who, (n, next))| {
            let left = next.saturating_sub(now);
            let full = if n >= max {
                ": full; new requests are refused until one is approved, cancelled or lapses"
            } else {
                ""
            };
            format!(
                "{who}: {n} of {max} pending, next lapses in {}h{:02}m{full}",
                left / 3600,
                left % 3600 / 60
            )
        })
        .collect()
}

fn now() -> Result<u64, String> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs())
}

/// `admin list | cert NAME | add NAME SPKI | remove NAME`.
fn admin_cmd(c: &Conn, sub: &str, rest: &[String]) -> Result<(), String> {
    let issued_at = now()?;
    let op_req = |op: vaultd::ops::Op| -> Result<proto::vault::AdminAuth, String> {
        let bytes = op.encode().map_err(|e| e.to_string())?;
        sign(
            c,
            vaultd::ops::OP_LABEL,
            &vaultd::ops::op_message(issued_at, &bytes),
        )
    };
    let req = match (sub, rest) {
        ("list" | "cert", _) => {
            let mut client = connect(c)?;
            let reply = client.call_checked(
                c,
                &VaultMsg::AdminAdminList(AdminSimple { request_id: rid() }),
            )?;
            let VaultMsg::AdminAdmins(l) = reply else {
                return show(reply);
            };
            return match (sub, rest) {
                ("list", []) => {
                    for e in &l.entries {
                        println!("{}\tsha256 {}", e.name, hex(&e.fingerprint).as_str());
                    }
                    Ok(())
                }
                ("cert", [name]) => {
                    let e = l
                        .entries
                        .iter()
                        .rfind(|e| e.name == *name)
                        .ok_or("no such admin")?;
                    std::io::stdout()
                        .write_all(&e.cert_der)
                        .map_err(|e| e.to_string())
                }
                _ => Err("usage: admin list | admin cert NAME".into()),
            };
        }
        ("add", [name, spki_file]) => {
            let spki = std::fs::read(spki_file).map_err(|e| format!("{spki_file}: {e}"))?;
            let auth = op_req(vaultd::ops::Op::AdminAdd {
                name: name.clone(),
                spki: spki.clone(),
            })?;
            VaultMsg::AdminAdminAdd(AdminAdminAdd {
                request_id: rid(),
                name: name.clone(),
                spki,
                issued_at,
                auth,
            })
        }
        ("remove", [name]) => {
            let auth = op_req(vaultd::ops::Op::AdminRemove(name.clone()))?;
            VaultMsg::AdminAdminRemove(AdminAdminRemove {
                request_id: rid(),
                name: name.clone(),
                issued_at,
                auth,
            })
        }
        _ => return Err("usage: admin list | cert NAME | add NAME SPKI | remove NAME".into()),
    };
    let mut client = connect(c)?;
    let reply = client.call_checked(c, &req)?;
    show(reply)
}

/// A break-glass read request, signed, issued now. It waits for a second
/// admin; then this admin collects it with [`collect`].
fn get(c: &Conn, name: SecretName, version: Option<u64>) -> Result<VaultMsg, String> {
    let issued_at = now()?;
    let op = vaultd::ops::Op::Get {
        name: name.clone(),
        version,
    }
    .encode()
    .map_err(|e| e.to_string())?;
    let auth = sign(
        c,
        vaultd::ops::OP_LABEL,
        &vaultd::ops::op_message(issued_at, &op),
    )?;
    Ok(VaultMsg::AdminGet(AdminGet {
        request_id: rid(),
        name,
        version,
        op_id: None,
        issued_at,
        auth,
        reply_key: Vec::new(),
    }))
}

/// Collect an approved break-glass read (only the admin who asked, once).
/// The keeper seals the value to a key made here for this request alone,
/// and the signature covers that key (N26).
fn collect(c: &Conn, id: &str, name: &SecretName) -> Result<(), String> {
    let op_id = vaultd::pki::parse_hex16(id).ok_or("bad operation ID")?;
    let issued_at = now()?;
    let key = crypto::e2e::AgentKemSecret::generate().map_err(|e| e.to_string())?;
    let reply_key = key.public_key().map_err(|e| e.to_string())?;
    let auth = sign(
        c,
        vaultd::ops::COLLECT_LABEL,
        &vaultd::ops::collect_message(&op_id, issued_at, &reply_key),
    )?;
    let request_id = rid();
    let req = VaultMsg::AdminGet(AdminGet {
        request_id,
        name: name.clone(),
        version: None,
        op_id: Some(op_id),
        issued_at,
        auth,
        reply_key,
    });
    let reply = connect(c)?.call_checked(c, &req)?;
    let VaultMsg::AdminSecretValue(v) = reply else {
        return show(reply);
    };
    if v.request_id != request_id || &v.name != name {
        return Err("the vault answered another request".into());
    }
    let info = vaultd::adminseal::get_info(&request_id, &op_id, name, v.version)
        .map_err(|e| e.to_string())?;
    let value = crypto::e2e::open_with(&key, &info, v.value.expose())
        .map_err(|_| "the value did not open: not sealed by the keeper for this request")?;
    let mut out = std::io::stdout().lock();
    out.write_all(value.as_slice()).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;
    eprintln!("(version {})", v.version);
    Ok(())
}

/// A delete request signed with this admin's key, issued now. It waits for
/// a second admin.
fn delete(c: &Conn, name: SecretName) -> Result<VaultMsg, String> {
    let issued_at = now()?;
    let op = vaultd::ops::Op::Delete(name.clone())
        .encode()
        .map_err(|e| e.to_string())?;
    let auth = sign(
        c,
        vaultd::ops::OP_LABEL,
        &vaultd::ops::op_message(issued_at, &op),
    )?;
    Ok(VaultMsg::AdminDelete(AdminDelete {
        request_id: rid(),
        name,
        issued_at,
        auth,
    }))
}

/// A restore request (always a rollback), signed with this admin's key,
/// issued now. It waits for a second admin.
fn restore(c: &Conn, counter: u64) -> Result<VaultMsg, String> {
    let issued_at = now()?;
    let op = vaultd::ops::Op::Restore(counter)
        .encode()
        .map_err(|e| e.to_string())?;
    let auth = sign(
        c,
        vaultd::ops::OP_LABEL,
        &vaultd::ops::op_message(issued_at, &op),
    )?;
    Ok(VaultMsg::AdminRestore(AdminRestore {
        request_id: rid(),
        counter,
        allow_rollback: true,
        issued_at,
        auth,
    }))
}

/// The second admin's step. vaultctl fetches the pending record, decodes
/// it itself, shows what it would do, and signs the hash of exactly that
/// record, after the admin confirms (`-y` skips the question, not the
/// review). The vault's own summary is shown too, marked as such: for a
/// policy push it names the secrets whose grants would change.
fn approve_op(c: &Conn, id: &str, yes: bool) -> Result<(), String> {
    use vaultd::ops::{Op, Pending, hex32, review_of};
    let op_id = vaultd::pki::parse_hex16(id).ok_or("bad operation ID")?;
    let mut client = connect(c)?;
    let reply = client.call_checked(
        c,
        &VaultMsg::AdminOpGet(AdminOpGet {
            request_id: rid(),
            op_id,
        }),
    )?;
    let VaultMsg::AdminOpRecord(rec) = reply else {
        return show(reply);
    };
    let p = Pending::decode(&rec.record).map_err(|_| "the vault sent a malformed record")?;
    if p.op_id != op_id {
        return Err("the vault sent another operation's record".into());
    }
    let review = review_of(&rec.record);
    println!("operation {id}");
    println!(
        "  requested by {} (key sha256 {})",
        p.requested_by,
        hex32(&p.requester_key)
    );
    println!("  expires at {} (unix)", p.expires_at);
    match &p.op {
        Op::Delete(n) => println!("  DELETE {}", n.as_str()),
        Op::Get { name, version } => println!(
            "  BREAK-GLASS READ of {} version {} (only {} can read it, once)",
            name.as_str(),
            version.map_or_else(|| "latest".to_owned(), |v| v.to_string()),
            p.requested_by
        ),
        Op::AdminAdd { name, spki } => println!(
            "  ADD ADMIN {name} with key sha256 {}",
            hex32(&crypto::hash::sha256(spki))
        ),
        Op::AdminRemove(name) => println!("  REMOVE ADMIN {name}"),
        Op::Restore(c) => println!(
            "  RESTORE THE DATABASE from backup {c}: a ROLLBACK, every write since is lost"
        ),
        Op::Policy { text, issued_at } => {
            println!("  REPLACE THE POLICY (signed at {issued_at}) with:");
            println!("----- policy -----");
            println!("{}", String::from_utf8_lossy(text));
            println!("----- end of policy -----");
        }
    }
    println!("  the vault says: {}", rec.summary);
    if !yes && !confirm()? {
        return Err("not approved".into());
    }
    let auth = sign(
        c,
        vaultd::ops::APPROVE_OP_LABEL,
        &vaultd::ops::approve_op_message(&op_id, &review),
    )?;
    let reply = client.call_checked(
        c,
        &VaultMsg::AdminApprove(AdminApproveOp {
            request_id: rid(),
            op_id,
            review,
            auth,
        }),
    )?;
    show(reply)
}

/// The requesting admin withdraws their own pending operation.
fn cancel_op(c: &Conn, id: &str) -> Result<VaultMsg, String> {
    let op_id = vaultd::pki::parse_hex16(id).ok_or("bad operation ID")?;
    let auth = sign(
        c,
        vaultd::ops::CANCEL_OP_LABEL,
        &vaultd::ops::cancel_op_message(&op_id),
    )?;
    Ok(VaultMsg::AdminCancelOp(AdminCancelOp {
        request_id: rid(),
        op_id,
        auth,
    }))
}

/// Ask on the terminal; anything but "yes" declines.
fn confirm() -> Result<bool, String> {
    use std::io::{BufRead as _, Write as _};
    // The console, not stdin/stdout: those may be redirected.
    #[cfg(unix)]
    let (input, output) = ("/dev/tty", "/dev/tty");
    #[cfg(windows)]
    let (input, output) = ("CONIN$", "CONOUT$");
    let open = |path: &str, read: bool| {
        std::fs::OpenOptions::new()
            .read(read)
            .write(!read)
            .open(path)
            .map_err(|e| format!("no terminal to confirm on ({e}); review, then use approve -y"))
    };
    let (tty_in, tty_out) = (open(input, true)?, open(output, false)?);
    let mut w = &tty_out;
    w.write_all(b"approve? type yes: ")
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::BufReader::new(&tty_in)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim() == "yes")
}

/// A policy push signed with this admin's key, issued now.
fn policy_push(c: &Conn, file: &str) -> Result<VaultMsg, String> {
    let policy = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let issued_at = now()?;
    let auth = sign(
        c,
        vaultd::adminsig::POLICY_LABEL,
        &vaultd::adminsig::policy_message(issued_at, &policy),
    )?;
    Ok(VaultMsg::AdminPolicyPush(AdminPolicyPush {
        request_id: rid(),
        policy,
        issued_at,
        auth,
    }))
}

/// The trusted EK CA bundle (PEM), signed with this admin's key, issued now.
/// Hosts whose EK certificate chains to one of these can reach tier T1.
fn ekca_push(c: &Conn, file: &str) -> Result<VaultMsg, String> {
    let bundle = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let issued_at = now()?;
    let auth = sign(
        c,
        vaultd::adminsig::EKCA_LABEL,
        &vaultd::adminsig::ekca_message(issued_at, &bundle),
    )?;
    Ok(VaultMsg::AdminEkcaPush(AdminEkcaPush {
        request_id: rid(),
        bundle,
        issued_at,
        auth,
    }))
}

/// Sign with this admin's key (the keeper checks it itself; DECISIONS N13).
fn sign(c: &Conn, label: &str, msg: &[u8]) -> Result<proto::vault::AdminAuth, String> {
    signer::open(&c.key, &c.cert)?.sign(label, msg)
}

/// A tier argument; T3 when absent.
fn parse_tier(t: Option<&String>) -> Result<Tier, String> {
    match t.map(String::as_str) {
        None | Some("T3") => Ok(Tier::T3),
        Some("T2") => Ok(Tier::T2),
        Some("T1") => Ok(Tier::T1),
        Some(t) => Err(format!("bad tier {t:?}")),
    }
}

/// Whether the fingerprint an admin typed (as `vault-agent enroll` printed
/// it, colons and case optional) is the vault's short fingerprint. All 32
/// hex digits must be typed: a prefix never matches.
fn fingerprint_matches(typed: &str, short: &str) -> bool {
    let strip = |s: &str| -> String {
        s.trim()
            .chars()
            .filter(|ch| *ch != ':')
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let (want, have) = (strip(typed), strip(short));
    want.len() == 32 && want == have
}

/// Approve a pending host, but only if its key fingerprint is the one the
/// host's operator read out from `vault-agent enroll`. The signature also
/// covers the hostname and tier typed here (not what the vault reports), so
/// the keeper refuses if the enrollment was relabelled.
fn approve(c: &Conn, id: &str, fp: &str, host: &str, tier: Tier) -> Result<(), String> {
    let id = vaultd::pki::parse_hex16(id).ok_or("bad enrollment ID")?;
    let mut client = connect(c)?;
    let reply = client.call_checked(
        c,
        &VaultMsg::AdminEnrollPending(AdminSimple { request_id: rid() }),
    )?;
    let VaultMsg::AdminEnrollList(list) = reply else {
        return show(reply);
    };
    let entry = list
        .entries
        .iter()
        .find(|e| e.enrollment_id == id)
        .ok_or("no pending enrollment with that ID")?;
    if !fingerprint_matches(
        fp,
        &vaultd::adminsig::short_fingerprint(&entry.key_fingerprint),
    ) {
        return Err(format!(
            "fingerprint mismatch: the vault has {} for {}; do not approve",
            vaultd::adminsig::short_fingerprint(&entry.key_fingerprint),
            entry.hostname
        ));
    }
    let fpr = entry.key_fingerprint;
    let auth = sign(
        c,
        vaultd::adminsig::APPROVE_LABEL,
        &vaultd::adminsig::approve_message(&id, &fpr, host, tier, &entry.review),
    )?;
    let reply = client.call_checked(
        c,
        &VaultMsg::AdminEnrollApprove(AdminEnrollApproval {
            request_id: rid(),
            id,
            key_fingerprint: fpr,
            auth,
        }),
    )?;
    show(reply)
}

/// Print every name under `prefix`, page by page.
fn list_all(c: &Conn, prefix: &str) -> Result<(), String> {
    let mut client = connect(c)?;
    let mut after = None;
    loop {
        let req = VaultMsg::AdminList(AdminList {
            request_id: rid(),
            prefix: prefix.to_owned(),
            after: after.take(),
        });
        match client.call_checked(c, &req)? {
            VaultMsg::AdminListResult(l) => {
                for e in &l.entries {
                    println!("{}\t{}", e.name.as_str(), e.latest_version);
                }
                match l.entries.last() {
                    Some(last) if l.more => after = Some(last.name.clone()),
                    _ => return Ok(()),
                }
            }
            other => return show(other),
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(Some(())) => ExitCode::SUCCESS,
        Ok(None) => usage(),
        Err(e) => {
            eprintln!("vaultctl: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ops_summary_counts_per_admin() {
        let op = |who: &str, expires_at| proto::vault::PendingOp {
            op_id: [0; 16],
            kind: 1,
            summary: String::new(),
            requested_by: who.into(),
            expires_at,
            review: [0; 32],
        };
        let mut ops = vec![op("bob", 1000 + 3600), op("alice", 1000 + 7260)];
        ops.extend((0..7).map(|_| op("alice", 1000 + 86_400)));
        assert_eq!(
            super::ops_summary(&ops, 1000),
            [
                "alice: 8 of 8 pending, next lapses in 2h01m: full; new requests are refused until one is approved, cancelled or lapses",
                "bob: 1 of 8 pending, next lapses in 1h00m",
            ]
        );
        assert!(super::ops_summary(&[], 1000).is_empty());
    }

    use super::*;
    use proto::vault::ErrorCode;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn unhex_round_trips_and_refuses_junk() {
        let bytes: Vec<u8> = (0u8..=255).collect();
        let h = hex(&bytes);
        assert_eq!(unhex(&h).as_deref().map(Vec::as_slice), Some(&bytes[..]));
        assert_eq!(
            unhex(" 0aFf\n").as_deref().map(Vec::as_slice),
            Some(&[0x0a, 0xff][..])
        );
        assert_eq!(unhex("").as_deref().map(Vec::len), Some(0));
        for bad in ["abc", "zz", "0g", "+1", "-1", "é0", "0 1"] {
            assert!(unhex(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn simple_commands_take_no_extra_words() {
        type Is = fn(&VaultMsg) -> bool;
        let cases: [(&[&str], Is); 6] = [
            (&["status"], |m| matches!(m, VaultMsg::AdminStatus(_))),
            (&["pending"], |m| {
                matches!(m, VaultMsg::AdminEnrollPending(_))
            }),
            (&["ops"], |m| matches!(m, VaultMsg::AdminOpsPending(_))),
            (&["audit", "verify"], |m| {
                matches!(m, VaultMsg::AdminAuditVerify(_))
            }),
            (&["backup", "now"], |m| {
                matches!(m, VaultMsg::AdminBackupNow(_))
            }),
            (&["backup", "verify"], |m| {
                matches!(m, VaultMsg::AdminBackupVerify(_))
            }),
        ];
        for (w, is) in cases {
            let m = simple(&args(w)).unwrap_or_else(|| panic!("{w:?}"));
            assert!(is(&m), "{w:?}");
            let mut more = w.to_vec();
            more.push("x");
            assert!(simple(&args(&more)).is_none(), "{more:?}");
        }
        for w in [&[][..], &["backup"], &["audit"], &["Status"], &["status "]] {
            assert!(simple(&args(w)).is_none(), "{w:?}");
        }
    }

    #[test]
    fn two_requests_never_share_an_id() {
        let ids: std::collections::HashSet<[u8; 16]> = (0..64).map(|_| rid()).collect();
        assert_eq!(ids.len(), 64);
    }

    #[test]
    fn tiers() {
        assert!(matches!(parse_tier(None), Ok(Tier::T3)));
        for (t, want) in [("T1", Tier::T1), ("T2", Tier::T2), ("T3", Tier::T3)] {
            assert_eq!(parse_tier(Some(&t.to_owned())).ok(), Some(want));
        }
        for bad in ["t1", "T0", "T4", "", " T1", "T1 "] {
            assert!(parse_tier(Some(&bad.to_owned())).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn fingerprint_must_be_whole_and_equal() {
        let fp = [0xabu8; 32];
        let short = vaultd::adminsig::short_fingerprint(&fp);
        assert!(fingerprint_matches(&short, &short));
        assert!(fingerprint_matches(&short.to_ascii_uppercase(), &short));
        assert!(fingerprint_matches(&short.replace(':', ""), &short));
        assert!(fingerprint_matches(&format!(" {short}\n"), &short));
        // A prefix, an empty string, one digit off, or extra digits: no.
        assert!(!fingerprint_matches(&short[..short.len() - 1], &short));
        assert!(!fingerprint_matches("", &short));
        assert!(!fingerprint_matches(":::", ""));
        let mut off = short.clone();
        off.replace_range(0..1, "b");
        assert!(!fingerprint_matches(&off, &short));
        assert!(!fingerprint_matches(&format!("{short}00"), &short));
        let other = vaultd::adminsig::short_fingerprint(&[0xacu8; 32]);
        assert!(!fingerprint_matches(&other, &short));
    }

    #[test]
    fn error_text_names_every_code() {
        for n in 1..=13u16 {
            let t = error_text(ErrorCode(n));
            assert!(t.starts_with(&format!("vault error {n}: ")), "{t}");
        }
        assert_eq!(error_text(ErrorCode(999)), "vault error 999");
        assert_eq!(error_text(ErrorCode(0)), "vault error 0");
    }

    #[test]
    fn audit_verify_failure_is_an_error() {
        assert!(show_audit(b"FAIL at 7: bad signature").is_err());
        assert!(show_audit(b"ok: 3 entries").is_ok());
        assert!(show_audit(b"").is_ok());
    }
}
