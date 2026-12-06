//! `nos-radius-stub --listen 0.0.0.0:1812 --secret S --user name:password:role ... [--omit-reply-ma]`
//! The e2e lab's RADIUS server.

use nos_radius::StubUser;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let (mut listen, mut secret, mut users) = ("0.0.0.0:1812".to_string(), String::new(), vec![]);
    let mut omit_ma = false;
    while let Some(flag) = args.next() {
        // Test the client's BlastRADIUS reply check (#1860): replies carry no MA.
        if flag == "--omit-reply-ma" {
            omit_ma = true;
            continue;
        }
        let value = args.next().unwrap_or_default();
        match flag.as_str() {
            "--listen" => listen = value,
            "--secret" => secret = value,
            "--user" => {
                let mut p = value.splitn(3, ':');
                if let (Some(name), Some(password), Some(role)) = (p.next(), p.next(), p.next()) {
                    users.push(StubUser {
                        name: name.into(),
                        password: password.into(),
                        role: role.into(),
                    });
                }
            }
            other => {
                eprintln!("unknown flag {other}");
                std::process::exit(2);
            }
        }
    }
    let addr = listen.parse().expect("--listen is host:port");
    nos_radius::serve_stub(addr, secret.as_bytes(), &users, omit_ma).await
}
