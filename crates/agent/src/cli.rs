//! What both entry points share: connection options and enrollment.

use openvault_agent::AgentError;
use openvault_agent::identity::Identity;
use openvault_agent::link::{self, Server};
use proto::vault::ErrorCode;
use std::path::PathBuf;
use zeroize::Zeroizing;

pub(crate) struct Opts {
    pub(crate) addr: String,
    pub(crate) name: String,
    pub(crate) ca: String,
    pub(crate) dir: PathBuf,
    /// The local endpoint: a socket path, or a pipe name on Windows.
    pub(crate) sock: PathBuf,
    /// TPM to enroll with (`device:/dev/tpmrm0`); none means software keys.
    pub(crate) tcti: Option<String>,
    /// `-e`: enroll with keys in the Secure Enclave through this helper (macOS).
    pub(crate) se_helper: Option<PathBuf>,
    /// Windows and macOS: the local group allowed on the pipe or socket.
    pub(crate) group: String,
    /// macOS: the account `run` drops to once its keys and socket are open.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) user: String,
}

impl Opts {
    /// Defaults from the environment and the platform, then the leading
    /// `-X value` flags of `args`; returns the options and the rest.
    pub(crate) fn parse(
        args: &[String],
        dir: &str,
        sock: &str,
        group: &str,
    ) -> (Self, Vec<String>) {
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        let mut o = Self {
            addr: env("OPENVAULT_ADDR"),
            name: env("OPENVAULT_NAME"),
            ca: env("OPENVAULT_CA"),
            dir: PathBuf::from(dir),
            sock: PathBuf::from(sock),
            tcti: None,
            se_helper: None,
            group: group.to_owned(),
            user: "_vaultagent".to_owned(),
        };
        let mut rest = args;
        while let [flag, val, tail @ ..] = rest {
            match flag.as_str() {
                "-H" => val.clone_into(&mut o.addr),
                "-N" => val.clone_into(&mut o.name),
                "-c" => val.clone_into(&mut o.ca),
                "-d" => o.dir = PathBuf::from(val),
                "-s" => o.sock = PathBuf::from(val),
                "-t" => o.tcti = Some(val.clone()),
                "-e" => o.se_helper = Some(PathBuf::from(val)),
                "-g" => val.clone_into(&mut o.group),
                "-u" => val.clone_into(&mut o.user),
                _ => break,
            }
            rest = tail;
        }
        (o, rest.to_vec())
    }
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

/// The nodes in `-H` and `-N`: comma-separated lists, primary first, the
/// same length (`-H vault1:7443,vault2:7443 -N vault1,vault2`).
pub(crate) fn nodes(addr: &str, name: &str) -> Result<Vec<(String, String)>, String> {
    let split = |s: &str| -> Vec<String> { s.split(',').map(|p| p.trim().to_owned()).collect() };
    let (addrs, names) = (split(addr), split(name));
    if addrs.len() != names.len() {
        return Err(format!(
            "-H names {} node(s) and -N {}: give one certificate name per address",
            addrs.len(),
            names.len()
        ));
    }
    if addrs.iter().chain(&names).any(String::is_empty) {
        return Err("-H and -N need an address and a name for every node".into());
    }
    Ok(addrs.into_iter().zip(names).collect())
}

pub(crate) fn server(o: &Opts) -> Result<Server, String> {
    let mut nodes = nodes(&o.addr, &o.name)?.into_iter();
    let (addr, name) = nodes.next().ok_or("no vault node")?;
    Ok(Server {
        addr,
        name,
        ca_der: std::fs::read(&o.ca).map_err(|e| format!("{}: {e}", o.ca))?,
        alternates: nodes.collect(),
        ..Server::default()
    })
}

pub(crate) fn enroll(o: &Opts, id: &str) -> Result<(), String> {
    use std::io::Read;
    let id = vaultd::pki::parse_hex16(id).ok_or("bad enrollment ID")?;
    // From stdin, not argv: other local users can read process arguments.
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .take(1024)
        .read_to_string(&mut line)
        .map_err(|e| e.to_string())?;
    let code = unhex(&line).ok_or("bad code")?;
    let ident = match (&o.tcti, &o.se_helper) {
        (Some(_), Some(_)) => return Err("-t and -e: choose the TPM or the Secure Enclave".into()),
        (Some(t), None) => Identity::generate_tpm(id, t),
        (None, Some(h)) => Identity::generate_se(id, h, &o.dir),
        (None, None) => Identity::generate(id),
    }
    .map_err(|e| e.to_string())?;
    // Save first: if the vault accepts the keys, they must not be lost.
    ident.save(&o.dir).map_err(|e| e.to_string())?;
    match link::enroll(&server(o)?, &ident, &code) {
        Err(AgentError::Refused(ErrorCode::NEEDS_APPROVAL)) => {
            let fp = vaultd::adminsig::key_fingerprint(&ident.ident.public_key());
            println!(
                "submitted; waiting for an admin to approve {}",
                vaultd::pki::hex16(&id)
            );
            println!(
                "key fingerprint: {}   (the admin must see the same value)",
                vaultd::adminsig::short_fingerprint(&fp)
            );
            Ok(())
        }
        Err(e) => Err(e.to_string()),
        Ok(()) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::nodes;

    #[test]
    fn node_lists() {
        let n = |a: &str, b: &str| nodes(a, b);
        assert_eq!(
            n("v1:7443", "v1").unwrap(),
            [("v1:7443".to_owned(), "v1".to_owned())]
        );
        assert_eq!(
            n("v1:7443, v2:7443", "v1,v2").unwrap(),
            [
                ("v1:7443".to_owned(), "v1".to_owned()),
                ("v2:7443".to_owned(), "v2".to_owned())
            ]
        );
        assert!(n("v1:7443,v2:7443", "v1").is_err());
        assert!(n("v1:7443,", "v1,v2").is_err());
        assert!(n("", "").is_err());
    }
}
