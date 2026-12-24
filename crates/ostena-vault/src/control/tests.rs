use super::*;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn socket(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ostena-vault-ctl-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("control.sock")
}

fn plain(bytes: &SecretBytes) -> Vec<u8> {
    // SECRET-EXPOSURE: test assertion on a throwaway value.
    #[expect(clippy::disallowed_methods)]
    let v = bytes.expose_secret().to_vec();
    v
}

#[test]
fn a_command_and_its_secret_part() {
    runtime().block_on(async {
        let path = socket("roundtrip");
        let listener = Listener::bind(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        let server = tokio::spawn(async move {
            for refuse in [false, true] {
                let mut caller = listener.accept().await.unwrap();
                let (request, secret) = caller.request().await.unwrap();
                assert_eq!(request, Request::Seal {});
                assert_eq!(plain(&secret), b"in");
                let answer = Answer {
                    value: serde_json::json!({ "x": 1 }),
                    secret: SecretBytes::from(b"out".to_vec()),
                };
                let result = if refuse {
                    Err(VaultError::Sealed)
                } else {
                    Ok(answer)
                };
                caller.answer(result).await.unwrap();
            }
        });
        let secret = SecretBytes::from(b"in".to_vec());
        let answer = call(&path, "nobody", &Request::Seal {}, &secret).await;
        let answer = answer.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(answer.value["x"], 1);
        assert_eq!(plain(&answer.secret), b"out");
        let refused = call(&path, "nobody", &Request::Seal {}, &secret)
            .await
            .err();
        assert!(refused.unwrap().to_string().starts_with("[VLT-E001]"));
        server.await.unwrap();
        assert!(!path.exists(), "socket removed with its listener");
    });
}

/// Malformed or oversized requests are refused, and the message does not
/// repeat their content.
#[test]
fn bad_requests_are_refused() {
    runtime().block_on(async {
        let path = socket("bad");
        let listener = Listener::bind(&path).unwrap();
        let frame = |json: &[u8]| {
            let len = u32::try_from(json.len()).unwrap().to_be_bytes();
            [&len[..], json, &[0; 4]].concat()
        };
        let too_long = u32::try_from(MAX_REQUEST + 1)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        for bad in [
            frame(b"hunter2"),
            frame(br#"{"command":"hunter2"}"#),
            frame(br#"{"command":"seal","hunter2":1}"#),
            too_long,
            frame(b"{}")[..5].to_vec(),
        ] {
            let mut client = UnixStream::connect(&path).await.unwrap();
            client.write_all(&bad).await.unwrap();
            client.shutdown().await.unwrap();
            let mut caller = listener.accept().await.unwrap();
            let e = caller.request().await.err().unwrap();
            assert_eq!(e.code(), "VLT-E025");
            assert!(!e.to_string().contains("hunter2"), "{e}");
        }
    });
}

#[test]
fn an_open_directory_or_a_busy_socket_is_refused() {
    runtime().block_on(async {
        let path = socket("open");
        let dir = path.parent().unwrap();
        let open = |mode| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let listener = Listener::bind(&path).unwrap();
        assert_eq!(Listener::bind(&path).unwrap_err().code(), "VLT-E025");
        open(0o755);
        assert!(connect(&path, "nobody").await.is_err());
        drop(listener);
        assert!(Listener::bind(&path).is_err());
        open(0o700);
        // A socket left by a killed service is replaced.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        assert!(Listener::bind(&path).is_ok());
    });
}
