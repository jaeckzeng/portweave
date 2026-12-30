#![cfg(windows)]
use portweave::signing::PrivatePipe;
use portweave_core::{
    agent::Agent,
    ssh::{Direction, Tunnel},
};
use ssh_key::{private::Ed25519Keypair, PublicKey};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
#[ignore = "requires disposable Windows runner with pinned client and Python fixture"]
fn real_tunnels() {
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let client = PathBuf::from(std::env::var_os("PW_TEST_CLIENT").unwrap());
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/ssh-tunnel-fixture.py");
    for direction in [Direction::Local, Direction::Remote] {
        let key = Ed25519Keypair::random(&mut rand_core::OsRng);
        let work = std::env::temp_dir().join(format!(
            "pw-{:032x}",
            u128::from_be_bytes(portweave::vault::random_id().unwrap())
        ));
        fs::create_dir(&work).unwrap();
        fs::write(
            work.join("identity.pub"),
            PublicKey::from(key.public).to_openssh().unwrap(),
        )
        .unwrap();
        let local = direction == Direction::Local;
        let mut peer = Guard(
            Command::new("python")
                .arg(&fixture)
                .arg(&work)
                .arg(if local { "local" } else { "remote" })
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        let port = loop {
            if let Ok(p) = fs::read_to_string(work.join("ready")) {
                if let Ok(n) = p.parse() {
                    break n;
                }
            }
            assert!(start.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(50));
        };
        let hosts = fs::read_to_string(work.join("hosts")).unwrap();
        let host = PublicKey::from_openssh(hosts.split_once(' ').unwrap().1.trim()).unwrap();
        let agent = Agent::new(key, host, "fixture".into()).unwrap();
        let pipe = PrivatePipe::new().unwrap();
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let socket = if local {
            drop(socket);
            None
        } else {
            Some(socket)
        };
        let other = "127.0.0.1:19876".parse().unwrap();
        let tunnel = Tunnel {
            server: "127.0.0.1",
            port,
            user: "fixture",
            direction,
            listener: if local { addr } else { other },
            target: if local { other } else { addr },
        };
        let mut cmd = Command::new(&client);
        cmd.args(tunnel.arguments().unwrap()).current_dir(&work);
        pipe.configure(&mut cmd);
        let mut ssh = portweave::process::ManagedChild::spawn(&mut cmd).unwrap();
        pipe.serve(ssh.child(), agent, Duration::from_secs(12))
            .unwrap();
        let start = Instant::now();
        if let Some(s) = &socket {
            s.set_nonblocking(true).unwrap();
        }
        let mut stream = loop {
            let result = if let Some(s) = &socket {
                s.accept().map(|v| v.0)
            } else {
                TcpStream::connect_timeout(&addr, Duration::from_millis(300))
            };
            if let Ok(s) = result {
                break s;
            }
            assert!(start.elapsed() < Duration::from_secs(6));
            thread::sleep(Duration::from_millis(40));
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0];
        if local {
            stream.write_all(b"A").unwrap();
        }
        stream.read_exact(&mut byte).unwrap();
        if local {
            assert_eq!(&byte, b"B");
        } else {
            assert_eq!(&byte, b"A");
            stream.write_all(b"B").unwrap();
        }
        drop(stream);
        assert!(peer.0.wait().unwrap().success());
        println!("{direction:?} forwarding authenticated and payload verified");
        drop(ssh);
        for file in ["identity.pub", "hosts", "ready"] {
            fs::remove_file(work.join(file)).unwrap();
        }
        fs::remove_dir(work).unwrap();
    }
}
