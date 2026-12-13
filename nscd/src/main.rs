//! `nos-nscd`: the NOS users for musl (#2010). musl has no NSS; it asks `/var/run/nscd/socket`
//! when a name is not in `/etc/passwd`. This answers passwd lookups by name and uid from the file
//! `nos-configd` writes and "not found" to everything else. Read-only, no state. glibc images
//! never run it: glibc asks the same socket and would take "no such group" as the answer.
//!
//! The protocol is musl's `src/passwd/nscd.h`: native-endian `i32`s, request
//! `{version = 2, type, key length}` then the NUL-terminated key.

use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

// Not a `nos-nss` dependency: that would pull `libnss` and `libc`.
#[path = "../../nss/src/parse.rs"]
mod parse;

const SOCKET: &str = "/run/nscd/socket";
const PASSWD: &str = "/run/nos-users/passwd";
/// One connection's whole budget: a stalled client must not hold the loop.
const DEADLINE: Duration = Duration::from_secs(1);

const VERSION: i32 = 2;
const GETPWBYNAME: i32 = 0;
const GETPWBYUID: i32 = 1;
const GETGRBYNAME: i32 = 2;
const GETGRBYGID: i32 = 3;
const GETINITGR: i32 = 15;
const MAX_KEY: usize = 65;

/// A stream whose reads and writes share one deadline.
struct Timed<'a>(&'a UnixStream, Instant);

impl Timed<'_> {
    fn left(&self) -> io::Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.left()?))?;
        self.0.read(buf)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.left()?))?;
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn word(c: &mut impl Read) -> io::Result<i32> {
    let mut b = [0; 4];
    c.read_exact(&mut b)?;
    Ok(i32::from_ne_bytes(b))
}

/// The reply to one request.
fn reply(kind: i32, key: &str, passwd: &str) -> Vec<u8> {
    let entry = match kind {
        GETPWBYNAME => parse::by_name(passwd, key),
        GETPWBYUID => key.parse().ok().and_then(|uid| parse::by_uid(passwd, uid)),
        _ => None,
    };
    let Some(e) = entry else {
        // The header of the asked kind with `found = 0`.
        let words = match kind {
            GETINITGR => 3,
            GETGRBYNAME | GETGRBYGID => 6,
            _ => 9,
        };
        let mut out = vec![0; words * 4];
        out[..4].copy_from_slice(&VERSION.to_ne_bytes());
        return out;
    };
    // name, password ("x"), gecos (empty), home, shell
    let strings = [&e.name, "x", "", &e.dir, &e.shell];
    let [name, pw, gecos, dir, shell] =
        strings.map(|s| u32::try_from(s.len() + 1).unwrap_or(u32::MAX));
    let header = [
        VERSION.cast_unsigned(),
        1,
        name,
        pw,
        e.uid,
        e.gid,
        gecos,
        dir,
        shell,
    ];
    let mut out: Vec<u8> = header.iter().flat_map(|w| w.to_ne_bytes()).collect();
    for s in strings {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    out
}

/// Serves one request; a malformed one gets no reply.
fn serve(stream: &UnixStream, passwd: &Path, budget: Duration) -> io::Result<()> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let mut c = Timed(stream, Instant::now() + budget);
    let (version, kind, len) = (word(&mut c)?, word(&mut c)?, word(&mut c)?);
    let len = usize::try_from(len).map_err(|_| bad())?;
    if version != VERSION || !(1..=MAX_KEY).contains(&len) {
        return Err(bad());
    }
    let mut key = vec![0; len];
    c.read_exact(&mut key)?;
    let key = key.strip_suffix(&[0]).ok_or_else(bad)?;
    let key = std::str::from_utf8(key).map_err(|_| bad())?;
    // No file (no user yet) is "not found", not an error.
    let users = std::fs::read_to_string(passwd).unwrap_or_default();
    c.write_all(&reply(kind, key, &users))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // What `nos-sandbox-exec` does for the other daemons. `nos-nscd` cannot go through it:
    // the trampoline is `0750 root:nos`, and the watchdog's spawn leaves this process
    // no group but its own.
    nos_sandbox::sys::no_new_privs()?;
    nos_sandbox::seccomp::install(&nos_sandbox::seccomp::deny_list()?)?;
    // A stale socket from before a restart; `bind` reports what is left.
    let _ = std::fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET)?;
    // Every uid may look users up.
    std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o666))?;
    // ponytail: one client at a time (each bounded by DEADLINE); threads if logins ever queue.
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = serve(&s, Path::new(PASSWD), DEADLINE) {
                    eprintln!("nos-nscd: request dropped: {e}");
                }
            }
            Err(e) => {
                eprintln!("nos-nscd: accept: {e}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "alice:20000:20001:/nonexistent:/usr/bin/nos\nbad:notanumber:1:/d:/s\n";

    /// Sends `request` to `serve` and returns what it answered.
    fn exchange(request: &[u8], passwd: &Path) -> Vec<u8> {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(request).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let _ = serve(&server, passwd, DEADLINE);
        drop(server);
        let mut out = Vec::new();
        // A request refused before it was all read closes with `ECONNRESET`.
        let _ = client.read_to_end(&mut out);
        out
    }

    fn request(version: i32, kind: i32, key: &[u8]) -> Vec<u8> {
        let len = i32::try_from(key.len()).unwrap();
        let mut r: Vec<u8> = [version, kind, len]
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .collect();
        r.extend_from_slice(key);
        r
    }

    fn words(w: &[i32]) -> Vec<u8> {
        w.iter().flat_map(|w| w.to_ne_bytes()).collect()
    }

    fn users(text: &str) -> tempfile::NamedTempFile {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), text).unwrap();
        f
    }

    #[test]
    fn a_user_is_found_by_name_and_by_uid() {
        let f = users(USERS);
        let mut want = words(&[2, 1, 6, 2, 20000, 20001, 1, 13, 13]);
        want.extend_from_slice(b"alice\0x\0\0/nonexistent\0/usr/bin/nos\0");
        let by_name = exchange(&request(2, GETPWBYNAME, b"alice\0"), f.path());
        let by_uid = exchange(&request(2, GETPWBYUID, b"20000\0"), f.path());
        assert_eq!(by_name, want);
        assert_eq!(by_uid, want);
    }

    #[test]
    fn each_request_kind_has_its_own_not_found_header() {
        let f = users(USERS);
        for (kind, key, len) in [
            (GETPWBYNAME, &b"carol\0"[..], 9),
            (GETPWBYUID, b"1\0", 9),
            (GETPWBYUID, b"alice\0", 9),
            (GETGRBYNAME, b"alice\0", 6),
            (GETGRBYGID, b"20001\0", 6),
            (GETINITGR, b"alice\0", 3),
            (99, b"alice\0", 9),
        ] {
            let mut want = vec![0; len];
            want[0] = 2;
            assert_eq!(
                exchange(&request(2, kind, key), f.path()),
                words(&want),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_malformed_uid_line_is_not_uid_zero() {
        let f = users(USERS);
        let mut want = vec![0; 9];
        want[0] = 2;
        for (kind, key) in [(GETPWBYUID, &b"0\0"[..]), (GETPWBYNAME, b"bad\0")] {
            assert_eq!(exchange(&request(2, kind, key), f.path()), words(&want));
        }
    }

    #[test]
    fn a_missing_file_is_not_found() {
        let mut want = vec![0; 9];
        want[0] = 2;
        let got = exchange(
            &request(2, GETPWBYNAME, b"alice\0"),
            Path::new("/no/such/file"),
        );
        assert_eq!(got, words(&want));
    }

    #[test]
    fn a_malformed_request_gets_no_reply() {
        let f = users(USERS);
        let long = [b'a'; MAX_KEY + 1];
        for r in [
            request(1, GETPWBYNAME, b"alice\0"),
            request(2, GETPWBYNAME, b""),
            request(2, GETPWBYNAME, &long),
            request(2, GETPWBYNAME, b"alice"),
            words(&[2, GETPWBYNAME, -1]),
            words(&[2]),
        ] {
            assert!(exchange(&r, f.path()).is_empty(), "{r:?}");
        }
    }

    #[test]
    fn a_stalled_client_is_dropped_at_the_deadline() {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(&words(&[2])).unwrap();
        let start = Instant::now();
        let e = serve(&server, Path::new("/dev/null"), Duration::from_millis(50)).unwrap_err();
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{e}"
        );
        assert!(start.elapsed() < DEADLINE);
    }
}
