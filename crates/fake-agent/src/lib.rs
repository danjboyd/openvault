//! vault-fake-agent: a stand-in for vault-agent's local socket, for the
//! client libraries' shared test suite (docs/m4-plan.md step 1).
//!
//! It serves the cases in `tests/shared/cases.txt`: no vault, no TLS, no
//! caller check. Names under `fake/` make it misbehave on purpose. Test
//! tool only: it holds its "secrets" in ordinary memory.
#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "test tool: bounded sizes from the frame decoder and the cases file"
)]

use proto::frame::{self, HEADER_LEN, MsgType};
use proto::local::{LocalErr, LocalMsg, LocalOk};
use proto::vault::ErrorCode;
use proto::{PROTOCOL_VERSION, SecretBytes};
use std::collections::HashMap;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixListener;

/// What a case expects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expect {
    /// The secret's bytes.
    Ok(Vec<u8>),
    /// The secret's bytes, each inverted: the agent serves `!b`. Runners
    /// compare without ever building the plain bytes (the memory-scan
    /// marker).
    OkInverted(Vec<u8>),
    /// The protocol error code.
    Refused(u16),
    /// A library-side failure of this kind: `bad-name`, `agent` or
    /// `protocol`.
    Error(String),
}

/// One line of the cases file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub name: String,
    pub expect: Expect,
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
        .collect()
}

/// Decode hex (for runners that read one line themselves).
#[must_use]
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    hex(s)
}

/// Parse the cases file. Names may contain single spaces; fields are
/// separated by tabs or runs of whitespace after the name's tab.
///
/// # Errors
/// The line number and text of the first bad line.
pub fn parse(text: &str) -> Result<Vec<Case>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || format!("cases line {}: {line}", n + 1);
        let (name, rest) = line.split_once('\t').ok_or_else(bad)?;
        let name = if name == "\"\"" {
            String::new()
        } else {
            name.to_owned()
        };
        let f: Vec<&str> = rest.split_whitespace().collect();
        let expect = match f.as_slice() {
            ["ok", h] => Expect::Ok(hex(h).ok_or_else(bad)?),
            ["ok", "repeat", b, count] => {
                let b = hex(b).filter(|b| b.len() == 1).ok_or_else(bad)?;
                let count: usize = count.parse().map_err(|_| bad())?;
                Expect::Ok(b.repeat(count))
            }
            ["ok-inverted", h] => Expect::OkInverted(hex(h).ok_or_else(bad)?),
            ["refused", c] => Expect::Refused(c.parse().map_err(|_| bad())?),
            ["error", k @ ("bad-name" | "agent" | "protocol")] => Expect::Error((*k).to_owned()),
            _ => return Err(bad()),
        };
        out.push(Case { name, expect });
    }
    Ok(out)
}

/// The cases by name, ready for [`serve_conn`].
pub type Table = HashMap<String, Expect>;

/// Index `cases` by name.
#[must_use]
pub fn table(cases: &[Case]) -> Table {
    cases
        .iter()
        .map(|c| (c.name.clone(), c.expect.clone()))
        .collect()
}

/// Serve `cases` on `listener` until it fails. One thread per connection.
#[cfg(unix)]
pub fn serve(listener: &UnixListener, cases: &[Case]) {
    let table = std::sync::Arc::new(table(cases));
    for conn in listener.incoming() {
        let Ok(s) = conn else { return };
        let table = table.clone();
        std::thread::spawn(move || {
            let _ = serve_conn(s, &table);
        });
    }
}

fn read_frame(s: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut h = [0u8; HEADER_LEN];
    match s.read_exact(&mut h) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let (_, _, len) = frame::decode_header(&h)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let mut buf = vec![0u8; HEADER_LEN + len];
    buf[..HEADER_LEN].copy_from_slice(&h);
    s.read_exact(&mut buf[HEADER_LEN..])?;
    Ok(Some(buf))
}

fn encode(m: &LocalMsg) -> std::io::Result<Vec<u8>> {
    m.encode_frame()
        .map(|f| f.to_vec())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))
}

/// A raw header, for replies the encoder would refuse to build.
fn header(ty: MsgType, len: u32) -> Vec<u8> {
    let mut h = vec![PROTOCOL_VERSION, ty.code(), 0, 0];
    h.extend_from_slice(&len.to_be_bytes());
    h
}

/// Answer requests on one connection until the client closes it. Any
/// byte stream works: a Unix socket, or (M5) a named-pipe instance.
///
/// # Errors
/// I/O errors on `s`.
pub fn serve_conn<S: Read + Write>(mut s: S, table: &Table) -> std::io::Result<()> {
    while let Some(f) = read_frame(&mut s)? {
        let (rid, name) = match LocalMsg::decode_frame(&f) {
            Ok(LocalMsg::Fetch(m)) => (m.request_id, m.name.as_str().to_owned()),
            Ok(LocalMsg::Ping(p)) => {
                s.write_all(&encode(&LocalMsg::Ping(p))?)?;
                continue;
            }
            _ => return Ok(()),
        };
        let ok = |v: &[u8]| {
            encode(&LocalMsg::Ok(LocalOk {
                request_id: rid,
                version: 1,
                value: SecretBytes::from_slice(v),
            }))
        };
        let reply = match name.as_str() {
            "fake/close" => return Ok(()),
            "fake/truncate" => {
                let full = ok(b"cut off midway through")?;
                s.write_all(&full[..full.len() / 2])?;
                return Ok(());
            }
            "fake/bad-rid" => {
                let mut wrong = rid;
                wrong[0] ^= 0xff;
                encode(&LocalMsg::Ok(LocalOk {
                    request_id: wrong,
                    version: 1,
                    value: SecretBytes::from_slice(b"for someone else"),
                }))?
            }
            "fake/zero-len" => {
                let mut r = header(MsgType::LocalOk, 28);
                r.extend_from_slice(&rid);
                r.extend_from_slice(&1u64.to_be_bytes());
                r.extend_from_slice(&0u32.to_be_bytes());
                r
            }
            "fake/oversize" => {
                let mut r = header(MsgType::LocalOk, 28 + 65537);
                r.extend_from_slice(&rid);
                r.extend_from_slice(&1u64.to_be_bytes());
                r.extend_from_slice(&65537u32.to_be_bytes());
                r.resize(r.len() + 65537, 0x42);
                r
            }
            "fake/garbage" => vec![0xff; 64],
            "fake/wrong-type" => {
                encode(&LocalMsg::Ping(proto::local::LocalPing { request_id: rid }))?
            }
            _ => match table.get(&name) {
                Some(Expect::Ok(v)) => ok(v)?,
                Some(Expect::OkInverted(inv)) => {
                    let v: Vec<u8> = inv.iter().map(|b| !b).collect();
                    ok(&v)?
                }
                Some(Expect::Refused(c)) => encode(&LocalMsg::Err(LocalErr {
                    request_id: rid,
                    code: ErrorCode(*c),
                }))?,
                _ => encode(&LocalMsg::Err(LocalErr {
                    request_id: rid,
                    code: ErrorCode::DENIED,
                }))?,
            },
        };
        s.write_all(&reply)?;
    }
    Ok(())
}
