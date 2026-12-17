use native_tls::{Identity, TlsAcceptor, TlsStream};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_LINE_BYTES: usize = 8192;
const TLS_READ_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Thread-safe chatroom state maintaining active membership and client TLS writers.
#[derive(Default)]
struct Chatroom {
    members: HashMap<String, Arc<Mutex<TlsStream<TcpStream>>>>,
}

impl Chatroom {
    fn new() -> Self {
        Self {
            members: HashMap::new(),
        }
    }

    fn has_member(&self, username: &str) -> bool {
        self.members.contains_key(username)
    }

    fn add_member(&mut self, username: String, writer: Arc<Mutex<TlsStream<TcpStream>>>) -> bool {
        if self.members.contains_key(&username) {
            false
        } else {
            self.members.insert(username, writer);
            true
        }
    }

    fn remove_member(&mut self, username: &str) -> bool {
        self.members.remove(username).is_some()
    }

    fn list_members(&self) -> Vec<String> {
        let mut list: Vec<String> = self.members.keys().cloned().collect();
        list.sort();
        list
    }

    /// Returns a cloned snapshot of all active TLS writers for broadcasting.
    fn get_all_writers(&self) -> Vec<Arc<Mutex<TlsStream<TcpStream>>>> {
        self.members.values().cloned().collect()
    }

    /// Retrieves a cloned TLS writer handle for a specific user if they are in the room.
    fn get_writer(&self, username: &str) -> Option<Arc<Mutex<TlsStream<TcpStream>>>> {
        self.members.get(username).cloned()
    }
}

/// Loads `cert.pem` and PKCS#8 `key.pem` into a `TlsAcceptor`.
fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> io::Result<TlsAcceptor> {
    let cert_pem = fs::read(cert_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to read certificate '{}': {}", cert_path.display(), e),
        )
    })?;
    let key_pem = fs::read(key_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to read private key '{}': {}", key_path.display(), e),
        )
    })?;

    let identity = Identity::from_pkcs8(&cert_pem, &key_pem).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to parse TLS identity from PEM files: {}", e),
        )
    })?;

    TlsAcceptor::new(identity).map_err(|e| {
        io::Error::new(
            io::ErrorKind::Other,
            format!("Failed to create TlsAcceptor: {}", e),
        )
    })
}

/// Sends a CRLF-terminated line over a client's TLS stream.
fn send_line(writer: &Arc<Mutex<TlsStream<TcpStream>>>, line: &str) -> io::Result<()> {
    let mut stream = match writer.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut payload = Vec::with_capacity(line.len() + 2);
    payload.extend_from_slice(line.as_bytes());
    payload.extend_from_slice(b"\r\n");
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(())
}

/// Sends a CRLF-terminated line, sends TLS close_notify, and closes the underlying TCP socket.
fn send_line_and_shutdown(writer: &Arc<Mutex<TlsStream<TcpStream>>>, line: &str) {
    let mut stream = match writer.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut payload = Vec::with_capacity(line.len() + 2);
    payload.extend_from_slice(line.as_bytes());
    payload.extend_from_slice(b"\r\n");
    let _ = stream.write_all(&payload);
    let _ = stream.flush();
    let _ = stream.shutdown();
    let _ = stream.get_ref().shutdown(Shutdown::Both);
}

/// Broadcasts a message line to client TLS writers, ignoring failed sockets per protocol spec.
fn broadcast_to_writers(writers: &[Arc<Mutex<TlsStream<TcpStream>>>], line: &str) {
    for writer in writers {
        let _ = send_line(writer, line);
    }
}

/// Validates a username according to Section I priority order.
fn validate_join_username(username: &str, room: &Chatroom) -> u16 {
    // 1. Missing or empty -> 104
    if username.is_empty() {
        return 104;
    }

    let char_count = username.chars().count();

    // 2. Longer than 16 characters -> 102 (takes priority over character validity)
    if char_count > 16 {
        return 102;
    }

    // 3. Contains a character outside a-z, A-Z, 0-9 -> 103
    for c in username.chars() {
        if !c.is_ascii_alphanumeric() {
            return 103;
        }
    }

    // 4. Already in use -> 101
    if room.has_member(username) {
        return 101;
    }

    // 5. Join succeeds -> 100
    100
}

/// Parses the recipient and message from the remainder of a PRIVATE command.
fn parse_private_args(remainder: &str) -> (&str, &str) {
    if remainder.is_empty() {
        return ("", "");
    }
    if let Some(space_idx) = remainder.find(' ') {
        let recipient = &remainder[..space_idx];
        let message = &remainder[space_idx + 1..];
        (recipient, message)
    } else {
        (remainder, "")
    }
}

enum ReadLineOutcome {
    Line(String),
    InvalidUtf8,
    Eof,
}

enum ReadLineError {
    ExceededLimit,
    Io(io::Error),
}

/// Scans `pending_in` for a `\r\n`-terminated line up to `MAX_LINE_BYTES`, reading from
/// `client_writer` in short-timeout slices so concurrent broadcasters are never blocked.
fn read_line_crlf_tls(
    client_writer: &Arc<Mutex<TlsStream<TcpStream>>>,
    pending_in: &mut Vec<u8>,
) -> Result<ReadLineOutcome, ReadLineError> {
    loop {
        let scan_len = pending_in.len().min(MAX_LINE_BYTES);
        for i in 1..scan_len {
            if pending_in[i - 1] == b'\r' && pending_in[i] == b'\n' {
                let line_bytes = pending_in[..i - 1].to_vec();
                pending_in.drain(..=i);
                return match String::from_utf8(line_bytes) {
                    Ok(s) => Ok(ReadLineOutcome::Line(s)),
                    Err(_) => Ok(ReadLineOutcome::InvalidUtf8),
                };
            }
        }

        if pending_in.len() >= MAX_LINE_BYTES {
            return Err(ReadLineError::ExceededLimit);
        }

        let mut tmp = [0u8; 4096];
        let read_res = {
            let mut stream = match client_writer.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            stream.read(&mut tmp)
        };

        match read_res {
            Ok(0) => {
                if pending_in.is_empty() {
                    return Ok(ReadLineOutcome::Eof);
                }
                return Err(ReadLineError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Connection closed before CRLF was reached",
                )));
            }
            Ok(n) => {
                pending_in.extend_from_slice(&tmp[..n]);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                // Yield briefly so concurrent senders can acquire `client_writer`, then poll again.
                continue;
            }
            Err(e) => return Err(ReadLineError::Io(e)),
        }
    }
}

/// Handles an individual TLS client connection in its own thread.
fn handle_client(
    stream: TcpStream,
    acceptor: Arc<TlsAcceptor>,
    chatroom: Arc<Mutex<Chatroom>>,
) {
    let peer_addr = match stream.peer_addr() {
        Ok(addr) => addr.to_string(),
        Err(_) => "unknown".to_string(),
    };

    println!("[+] Client connected from: {}", peer_addr);

    let tls_stream = match acceptor.accept(stream) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[!] [{}] TLS handshake failed: {}", peer_addr, e);
            return;
        }
    };

    if let Err(e) = tls_stream
        .get_ref()
        .set_read_timeout(Some(TLS_READ_POLL_INTERVAL))
    {
        eprintln!(
            "[!] [{}] Failed to configure TLS read poll timeout: {}",
            peer_addr, e
        );
        return;
    }

    println!("[+] [{}] TLS handshake succeeded.", peer_addr);

    let client_writer = Arc::new(Mutex::new(tls_stream));
    let mut current_user: Option<String> = None;
    let mut pending_in: Vec<u8> = Vec::new();

    loop {
        match read_line_crlf_tls(&client_writer, &mut pending_in) {
            Ok(ReadLineOutcome::InvalidUtf8) => {
                println!("[!] [{}] Line was not valid UTF-8, replying 500", peer_addr);
                let _ = send_line(&client_writer, "500");
                continue;
            }
            Ok(ReadLineOutcome::Line(raw_line)) => {
                let line = raw_line.as_str();
                println!("[{}]: {}", peer_addr, line);

                if line.starts_with("JOIN ") || line == "JOIN" {
                    if current_user.is_some() {
                        println!(
                            "[!] [{}] Already in room ('{}'), rejecting second JOIN with 500",
                            peer_addr,
                            current_user.as_ref().unwrap()
                        );
                        let _ = send_line(&client_writer, "500");
                        continue;
                    }

                    let username = if line.starts_with("JOIN ") {
                        &line[5..]
                    } else {
                        ""
                    };

                    let status = {
                        let mut room = chatroom.lock().unwrap();
                        let status = validate_join_username(username, &room);

                        if status == 100 {
                            room.add_member(username.to_string(), Arc::clone(&client_writer));
                            current_user = Some(username.to_string());
                            let members = room.list_members();
                            println!(
                                "[+] [{}] '{}' successfully joined the chatroom (status 100).",
                                peer_addr, username
                            );
                            println!("[=] Current Members ({}): {:?}", members.len(), members);
                            let push_msg = format!("JOINED {}", username);
                            let writers_to_notify = room.get_all_writers();
                            broadcast_to_writers(&writers_to_notify, &push_msg);
                        }
                        status
                    };

                    if status == 100 {
                        let _ = send_line(&client_writer, "100");
                    } else {
                        println!(
                            "[!] [{}] JOIN '{}' rejected with status {}",
                            peer_addr, username, status
                        );
                        let _ = send_line(&client_writer, &status.to_string());
                    }
                } else if line.starts_with("PUBLIC ") || line == "PUBLIC" {
                    let sender_name = match current_user {
                        Some(ref name) => name.clone(),
                        None => {
                            println!("[!] [{}] PUBLIC before JOIN, replying 500", peer_addr);
                            let _ = send_line(&client_writer, "500");
                            continue;
                        }
                    };

                    let message = if line.starts_with("PUBLIC ") {
                        &line[7..]
                    } else {
                        ""
                    };

                    if message.contains('\r') || message.contains('\n') {
                        println!(
                            "[!] [{}] PUBLIC message contains CR or LF, replying 500",
                            peer_addr
                        );
                        let _ = send_line(&client_writer, "500");
                        continue;
                    }

                    if message.chars().count() > 1000 {
                        println!("[!] [{}] PUBLIC message > 1000 chars, replying 301", peer_addr);
                        let _ = send_line(&client_writer, "301");
                        continue;
                    }

                    let writers = {
                        let room = chatroom.lock().unwrap();
                        room.get_all_writers()
                    };

                    let push_msg = format!("PUBLIC {} {}", sender_name, message);
                    broadcast_to_writers(&writers, &push_msg);

                    let _ = send_line(&client_writer, "300");
                    println!(
                        "[*] [{}] ({}) broadcast public message (status 300)",
                        peer_addr, sender_name
                    );
                } else if line.starts_with("PRIVATE ") || line == "PRIVATE" {
                    let sender_name = match current_user {
                        Some(ref name) => name.clone(),
                        None => {
                            println!("[!] [{}] PRIVATE before JOIN, replying 500", peer_addr);
                            let _ = send_line(&client_writer, "500");
                            continue;
                        }
                    };

                    let remainder = if line.starts_with("PRIVATE ") {
                        &line[8..]
                    } else {
                        ""
                    };

                    let (recipient, message) = parse_private_args(remainder);

                    if recipient.is_empty()
                        || recipient.chars().count() > 16
                        || !recipient.chars().all(|c| c.is_ascii_alphanumeric())
                    {
                        println!(
                            "[!] [{}] PRIVATE recipient '{}' invalid, replying 403",
                            peer_addr, recipient
                        );
                        let _ = send_line(&client_writer, "403");
                        continue;
                    }

                    if message.contains('\r') || message.contains('\n') {
                        println!(
                            "[!] [{}] PRIVATE message contains CR or LF, replying 500",
                            peer_addr
                        );
                        let _ = send_line(&client_writer, "500");
                        continue;
                    }

                    if message.chars().count() > 1000 {
                        println!(
                            "[!] [{}] PRIVATE message > 1000 chars, replying 402",
                            peer_addr
                        );
                        let _ = send_line(&client_writer, "402");
                        continue;
                    }

                    let target_writer = {
                        let room = chatroom.lock().unwrap();
                        room.get_writer(recipient)
                    };

                    match target_writer {
                        None => {
                            println!(
                                "[!] [{}] PRIVATE recipient '{}' not in room, replying 401",
                                peer_addr, recipient
                            );
                            let _ = send_line(&client_writer, "401");
                        }
                        Some(writer) => {
                            let push_msg = format!("PRIVATE {} {}", sender_name, message);
                            let _ = send_line(&writer, &push_msg);

                            let _ = send_line(&client_writer, "400");
                            println!(
                                "[*] [{}] ({}) -> ({}) private message delivered (status 400)",
                                peer_addr, sender_name, recipient
                            );
                        }
                    }
                } else if line == "EXIT" {
                    if let Some(ref name) = current_user {
                        remove_member_and_announce_left(
                            &chatroom,
                            name,
                            &peer_addr,
                            "exited the chatroom",
                        );
                    } else {
                        println!("[-] [{}] Client exited (was not in room).", peer_addr);
                    }

                    send_line_and_shutdown(&client_writer, "200");
                    current_user = None;
                    break;
                } else if line.starts_with("EXIT ") {
                    println!("[!] [{}] Malformed EXIT line, replying 500", peer_addr);
                    let _ = send_line(&client_writer, "500");
                } else if line.starts_with("JOINED ")
                    || line == "JOINED"
                    || line.starts_with("LEFT ")
                    || line == "LEFT"
                {
                    println!(
                        "[!] [{}] Forbidden client command ('{}'), replying 500",
                        peer_addr, line
                    );
                    let _ = send_line(&client_writer, "500");
                } else {
                    println!(
                        "[!] [{}] Unrecognized or invalid command, replying 500",
                        peer_addr
                    );
                    let _ = send_line(&client_writer, "500");
                }
            }
            Ok(ReadLineOutcome::Eof) => {
                println!("[-] Client disconnected (EOF): {}", peer_addr);
                break;
            }
            Err(ReadLineError::ExceededLimit) => {
                eprintln!(
                    "[!] [{}] Line exceeded 8192 bytes limit. Closing connection.",
                    peer_addr
                );
                break;
            }
            Err(ReadLineError::Io(e)) => {
                eprintln!("[!] Connection error with {}: {}", peer_addr, e);
                break;
            }
        }
    }

    if let Some(ref name) = current_user {
        remove_member_and_announce_left(
            &chatroom,
            name,
            &peer_addr,
            "disconnected unexpectedly",
        );
    }

    if let Ok(mut stream) = client_writer.lock() {
        let _ = stream.shutdown();
        let _ = stream.get_ref().shutdown(Shutdown::Both);
    }
}

/// Removes a member and sends `LEFT <username>` to remaining users before releasing the room lock.
fn remove_member_and_announce_left(
    chatroom: &Arc<Mutex<Chatroom>>,
    username: &str,
    peer_addr: &str,
    reason: &str,
) {
    let mut room = chatroom.lock().unwrap();
    if room.remove_member(username) {
        let members = room.list_members();
        println!("[-] [{}] '{}' {}.", peer_addr, username, reason);
        println!("[=] Current Members ({}): {:?}", members.len(), members);
        let remaining_writers = room.get_all_writers();
        let left_msg = format!("LEFT {}", username);
        broadcast_to_writers(&remaining_writers, &left_msg);
    }
}

/// Accepts incoming TCP connections and performs TLS handshake + client handling per thread.
fn serve_listener(listener: TcpListener, acceptor: Arc<TlsAcceptor>) -> io::Result<()> {
    let chatroom = Arc::new(Mutex::new(Chatroom::new()));

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let chatroom_clone = Arc::clone(&chatroom);
                let acceptor_clone = Arc::clone(&acceptor);
                thread::spawn(move || {
                    handle_client(stream, acceptor_clone, chatroom_clone);
                });
            }
            Err(e) => {
                eprintln!("Failed to accept incoming connection: {}", e);
            }
        }
    }

    Ok(())
}

fn main() -> io::Result<()> {
    let cert_path = env::var("TLS_CERT_PATH").unwrap_or_else(|_| "cert.pem".to_string());
    let key_path = env::var("TLS_KEY_PATH").unwrap_or_else(|_| {
        if Path::new("certs/key.pem").exists() {
            "certs/key.pem".to_string()
        } else {
            "key.pem".to_string()
        }
    });

    let acceptor = Arc::new(load_tls_acceptor(
        Path::new(&cert_path),
        Path::new(&key_path),
    )?);

    let bind_addr = env::var("TLS_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:3500".to_string());
    let listener = TcpListener::bind(&bind_addr)?;
    println!(
        "TLS Chatroom server listening on {} (cert: {}, key: {})",
        bind_addr, cert_path, key_path
    );
    serve_listener(listener, acceptor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use native_tls::{Certificate, TlsConnector};
    use std::io::BufReader;
    use std::net::SocketAddr;
    use std::path::PathBuf;

    struct TlsTestClient {
        stream: TlsStream<TcpStream>,
        pending: Vec<u8>,
    }

    impl TlsTestClient {
        fn connect(addr: SocketAddr, domain: &str, cert_path: &Path) -> Self {
            let cert_bytes = fs::read(cert_path).expect("read cert.pem");
            let cert = Certificate::from_pem(&cert_bytes).expect("parse cert.pem");
            let connector = TlsConnector::builder()
                .add_root_certificate(cert)
                .build()
                .expect("build TlsConnector");

            let tcp = TcpStream::connect(addr).expect("tcp connect");
            tcp.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set read timeout");
            let stream = connector
                .connect(domain, tcp)
                .expect("tls connect with cert.pem");
            Self {
                stream,
                pending: Vec::new(),
            }
        }

        fn send_raw(&mut self, bytes: &[u8]) {
            self.stream.write_all(bytes).expect("tls write");
            self.stream.flush().expect("tls flush");
        }

        fn send_line(&mut self, line: &str) {
            self.send_raw(format!("{}\r\n", line).as_bytes());
        }

        fn read_line(&mut self) -> Option<String> {
            loop {
                for i in 1..self.pending.len() {
                    if self.pending[i - 1] == b'\r' && self.pending[i] == b'\n' {
                        let line = self.pending[..i - 1].to_vec();
                        self.pending.drain(..=i);
                        return Some(String::from_utf8(line).expect("valid utf8"));
                    }
                }

                let mut buf = [0u8; 1024];
                match self.stream.read(&mut buf) {
                    Ok(0) => {
                        if self.pending.is_empty() {
                            return None;
                        }
                        panic!(
                            "EOF before CRLF: {:?}",
                            String::from_utf8_lossy(&self.pending)
                        );
                    }
                    Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                    Err(e) => panic!("tls read failed: {}", e),
                }
            }
        }

        fn expect_line(&mut self, expected: &str) {
            let actual = self
                .read_line()
                .unwrap_or_else(|| panic!("expected {:?}, got EOF", expected));
            assert_eq!(actual, expected);
        }

        fn expect_eof(&mut self) {
            let mut buf = [0u8; 8];
            let n = self.stream.read(&mut buf).expect("read for EOF");
            assert_eq!(n, 0, "expected EOF, got {} bytes", n);
        }

        fn join(&mut self, username: &str) {
            self.send_line(&format!("JOIN {}", username));
            let first = self.read_line().expect("first join line");
            let second = self.read_line().expect("second join line");
            let joined = format!("JOINED {}", username);
            assert!(
                (first == "100" && second == joined) || (first == joined && second == "100"),
                "unexpected join responses: {:?}, {:?}",
                first,
                second
            );
        }
    }

    fn cert_and_key_paths() -> (PathBuf, PathBuf) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        (dir.join("cert.pem"), dir.join("certs").join("key.pem"))
    }

    fn start_tls_test_server() -> (SocketAddr, PathBuf) {
        let (cert_path, key_path) = cert_and_key_paths();
        let acceptor = Arc::new(load_tls_acceptor(&cert_path, &key_path).expect("load tls"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        thread::spawn(move || {
            let _ = serve_listener(listener, acceptor);
        });
        (addr, cert_path)
    }

    #[test]
    fn tls_untrusted_client_is_rejected_without_cert_pem() {
        let (addr, _) = start_tls_test_server();
        let connector = TlsConnector::new().expect("default TlsConnector");
        let tcp = TcpStream::connect(addr).expect("tcp connect");
        let res = connector.connect("localhost", tcp);
        assert!(
            res.is_err(),
            "connection without trusting cert.pem must fail verification"
        );
    }

    #[test]
    fn tls_full_protocol_join_public_private_exit() {
        let (addr, cert_path) = start_tls_test_server();

        let mut alice = TlsTestClient::connect(addr, "localhost", &cert_path);
        alice.send_line("PUBLIC beforejoin");
        alice.expect_line("500");

        alice.send_line("JOIN bad!user");
        alice.expect_line("103");
        alice.join("alice");

        // Verify IP SAN (`127.0.0.1`) also passes verification using cert.pem.
        let mut bob = TlsTestClient::connect(addr, "127.0.0.1", &cert_path);
        bob.join("bob");
        alice.expect_line("JOINED bob");

        alice.send_line("PUBLIC hello over tls");
        alice.expect_line("PUBLIC alice hello over tls");
        alice.expect_line("300");
        bob.expect_line("PUBLIC alice hello over tls");

        bob.send_line("PRIVATE nobody test");
        bob.expect_line("401");

        bob.send_line("PRIVATE alice encrypted secret");
        bob.expect_line("400");
        alice.expect_line("PRIVATE bob encrypted secret");

        alice.send_line("EXIT");
        alice.expect_line("200");
        alice.expect_eof();
        bob.expect_line("LEFT alice");

        bob.send_line("EXIT");
        bob.expect_line("200");
        bob.expect_eof();
    }

    #[test]
    fn tls_pipelining_invalid_utf8_and_8192_byte_limit() {
        let (addr, cert_path) = start_tls_test_server();

        let mut alice = TlsTestClient::connect(addr, "localhost", &cert_path);
        alice.join("alice");

        let mut bob = TlsTestClient::connect(addr, "localhost", &cert_path);
        bob.join("bob");
        alice.expect_line("JOINED bob");

        // Invalid UTF-8 -> 500, stays connected.
        bob.send_raw(b"PUBLIC \xff\xfe\r\n");
        bob.expect_line("500");

        // Pipelined commands in a single TLS write.
        bob.send_raw(b"PUBLIC one\r\nPUBLIC two\r\n");
        bob.expect_line("PUBLIC bob one");
        bob.expect_line("300");
        bob.expect_line("PUBLIC bob two");
        bob.expect_line("300");
        alice.expect_line("PUBLIC bob one");
        alice.expect_line("PUBLIC bob two");

        // Exact 8192 bytes without CRLF -> server closes connection and announces LEFT bob.
        bob.send_raw(&vec![b'x'; 8192]);
        bob.expect_eof();
        alice.expect_line("LEFT bob");

        alice.send_line("EXIT");
        alice.expect_line("200");
    }

    #[test]
    fn tls_plaintext_client_cannot_bypass_tls() {
        let (addr, _) = start_tls_test_server();
        let mut raw = TcpStream::connect(addr).expect("tcp connect");
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = raw.write_all(b"JOIN plain\r\n");
        let _ = raw.flush();

        let mut reader = BufReader::new(raw);
        let mut buf = [0u8; 64];
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => {}
            Ok(n) => {
                // Should not receive a plaintext protocol reply like "100\r\n"
                assert!(!buf[..n].starts_with(b"100"));
            }
        }
    }
}
