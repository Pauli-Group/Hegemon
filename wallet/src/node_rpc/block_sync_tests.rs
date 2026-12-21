use super::*;
use crate::node_rpc::NATIVE_ACTION_BODY_CHUNK_RPC_SCHEMA;
use crate::poseidon2_v8_sync::{canonical_action_id_exact, canonical_test_action_bytes};
use codec::Encode;
use hegemon_hash384::{blake2b_384_domain_hash, domains};
use jsonrpsee_http_client::types::ErrorObjectOwned;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Instant;

fn call_error(code: i32, msg: &str) -> RpcError {
    RpcError::Call(ErrorObjectOwned::owned(code, msg, None::<()>))
}

#[test]
fn typed_retries_are_bounded_and_rate_limits_have_a_separate_budget() {
    let mut retries = ReadRetries::default();
    for (i, base) in [100, 200, 400, 800, 1600, 2000, 2000, 2000]
        .into_iter()
        .enumerate()
    {
        let code = if i % 2 == 0 { -32057 } else { -32058 };
        let wait = retries
            .delay(CHUNK, &call_error(code, "retry"))
            .unwrap()
            .as_millis();
        assert!((base..=base + base / 4).contains(&wait));
    }
    assert!(retries.delay(CHUNK, &call_error(-32058, "busy")).is_none());
    let quota = call_error(-32075, "rate");
    let http = RpcError::Transport(HttpError::Rejected { status_code: 429 }.into());
    for (mut policy, first, second) in [
        (retries, &quota, &http),
        (ReadRetries::default(), &http, &quota),
    ] {
        let wait = policy.delay("chain_getBlockHash", first).unwrap();
        assert!((60_000..=60_500).contains(&wait.as_millis()));
        assert!(policy.delay(RANGE, second).is_none());
    }
    let mut policy = ReadRetries::default();
    assert!(policy
        .delay("chain_getBlockHash", &call_error(-32057, "defer"))
        .is_none());
    for error in [
        call_error(-32602, "busy -32058"),
        call_error(-32070, "submission limited"),
        RpcError::Transport(HttpError::Rejected { status_code: 500 }.into()),
        RpcError::Custom("retry -32057 HTTP 429".to_owned()),
        RpcError::RequestTimeout,
    ] {
        assert!(policy.delay(RANGE, &error).is_none());
        assert!(!range_method_missing(&error));
    }
    assert!(range_method_missing(&call_error(
        -32601,
        "Method not found"
    )));
    assert!(!range_method_missing(&call_error(
        -32602,
        "method not found: chain_getBlockActionsChunk"
    )));
}

fn hash(n: u8) -> String {
    format!("0x{}", hex::encode([n; 32]))
}

fn row(height: u8) -> Value {
    let action = canonical_test_action_bytes(height);
    let id = canonical_action_id_exact(&action).unwrap();
    let body = vec![action].encode();
    let digest = blake2b_384_domain_hash(domains::NATIVE_ACTION_BODY_V3, [body.as_slice()]);
    json!({
        "schema": NATIVE_ACTION_BODY_CHUNK_RPC_SCHEMA, "height": height,
        "block_hash": hash(height), "parent_hash": hash(height - 1),
        "tx_count": 1, "extrinsics_root": hex::encode(protocol_kernel::compute_native_action_root_v1(&[id])),
        "action_body_hash": hex::encode(digest), "action_body_len": body.len(),
        "chunk_index": 0, "chunk_count": 1, "chunk_len": body.len(),
        "chunk": format!("0x{}", hex::encode(body)),
    })
}

#[test]
fn page_enforces_count_total_bytes_and_complete_single_chunks() {
    let parse = serde_json::from_value::<BlockPage>;
    assert!(parse(json!(vec![row(1); 33])).is_err());
    let mut r = row(1);
    r["chunk_count"] = json!(2);
    assert!(parse(json!([r])).is_err());
    let mut large = row(2);
    large["action_body_len"] = json!(MAX_NATIVE_ACTION_BODY_CHUNK_BYTES);
    large["chunk"] = json!(format!(
        "0x{}",
        "00".repeat(MAX_NATIVE_ACTION_BODY_CHUNK_BYTES)
    ));
    assert!(parse(json!([row(1), large])).is_err());
    let valid = json!([row(1), row(2)]);
    assert!(parse(valid.clone())
        .unwrap()
        .validate(1, 1, [1; 32])
        .is_err());
    assert!(parse(valid).unwrap().validate(1, 2, [3; 32]).is_err());
}

#[test]
fn page_rejects_discontinuities_and_reuses_all_chunk_and_body_checks() {
    for (field, bad) in [
        ("height", json!(3)),
        ("parent_hash", json!(hash(4))),
        ("block_hash", json!(hash(1))),
        ("block_hash", json!(hash(0))),
        ("schema", json!("other")),
        ("chunk_index", json!(1)),
        ("tx_count", json!(0)),
        ("extrinsics_root", json!(hash(4))),
        ("action_body_hash", json!(hex::encode([0u8; 48]))),
    ] {
        let mut second = row(2);
        second[field] = bad;
        let page: BlockPage = serde_json::from_value(json!([row(1), second])).unwrap();
        assert!(page.validate(1, 2, [1; 32]).is_err(), "{field}");
    }
}

type Exchange = (&'static str, Value, Value);

// Test-only loopback server. Compare every method and parameter, including
// requests after a retry, and echo the actual request id chosen by jsonrpsee.
async fn client_for(script: Vec<Exchange>) -> (NodeRpcClient, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let timeout = Duration::from_secs(10);
        for (method, params, mut response) in script {
            let deadline = Instant::now() + timeout;
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "missing request {method}");
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("fixture accept: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            stream.set_write_timeout(Some(timeout)).unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                assert!(header.len() < 16384);
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                header.push(byte[0]);
            }
            let n: usize = std::str::from_utf8(&header)
                .unwrap()
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().unwrap())
                })
                .unwrap();
            assert!(n <= 16384);
            let mut body = vec![0; n];
            stream.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(request["method"], method);
            assert_eq!(request["params"], params);
            response["jsonrpc"] = json!("2.0");
            response["id"] = request["id"].clone();
            let body = response.to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        }
    });
    (NodeRpcClient::connect(&endpoint).await.unwrap(), server)
}

fn lookup(height: u8) -> Exchange {
    (
        "chain_getBlockHash",
        json!([height]),
        json!({"result":hash(height)}),
    )
}

#[tokio::test]
async fn range_retries_same_page_returns_verified_prefix_and_rechecks_final_hash() {
    let args = json!([7, 32]);
    let result = json!({"result":[row(7), row(8)]});
    let (client, server) = client_for(vec![
        lookup(7),
        (
            RANGE,
            args.clone(),
            json!({"error":{"code":-32058,"message":"busy"}}),
        ),
        (RANGE, args.clone(), result.clone()),
        lookup(8),
        lookup(7),
        (RANGE, args, result),
        ("chain_getBlockHash", json!([8]), json!({"result":hash(9)})),
    ])
    .await;
    assert!(client.canonical_block_range(0, 1).await.is_err());
    assert!(client.canonical_block_range(9, 8).await.is_err());
    let blocks = client.canonical_block_range(7, u64::MAX).await.unwrap();
    assert_eq!(blocks.len(), 2);
    for (block, h) in blocks.iter().zip([7, 8]) {
        assert_eq!(block.height, u64::from(h));
        assert_eq!(block.hash, [h; 32]);
        assert_eq!(block.parent_hash, [h - 1; 32]);
        assert_eq!(block.action_bytes, vec![canonical_test_action_bytes(h)]);
    }
    assert!(matches!(
        client.canonical_block_range(7, u64::MAX).await,
        Err(WalletError::InvalidState(
            "canonical range changed during wallet fetch"
        ))
    ));
    server.join().unwrap();
}

#[tokio::test]
async fn missing_range_method_is_cached_and_chunk_zero_keeps_its_hash() {
    let (client, server) = client_for(vec![
        lookup(7),
        (RANGE, json!([7, 2]), json!({"error":{"code":-32602,"message":"method not found: chain_getBlockActionsRange"}})),
        (CHUNK, json!([hash(7), 0]), json!({"error":{"code":-32057,"message":"deferred"}})),
        (CHUNK, json!([hash(7), 0]), json!({"result":row(7)})),
        lookup(7),
        lookup(8),
        (CHUNK, json!([hash(8), 0]), json!({"result":row(8)})),
        lookup(8),
    ]).await;
    for h in [7, 8] {
        let blocks = client.canonical_block_range(h, h + 1).await.unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].height, h);
    }
    server.join().unwrap();
}

#[tokio::test]
async fn oversized_first_body_uses_chunks_and_retries_exact_second_chunk() {
    // The final byte deliberately corrupts the declared body digest. Retrying
    // the second chunk must not skip the original verification step.
    let mut first = row(7);
    let cap = MAX_NATIVE_ACTION_BODY_CHUNK_BYTES;
    first["chunk_count"] = json!(2);
    first["chunk_len"] = json!(cap);
    first["action_body_len"] = json!(cap + 1);
    let mut second = first.clone();
    first["chunk"] = json!(format!("0x{}", "00".repeat(cap)));
    second["chunk_index"] = json!(1);
    second["chunk_len"] = json!(1);
    second["chunk"] = json!("0xff");
    let (client, server) = client_for(vec![
        lookup(7),
        (RANGE, json!([7, 2]), json!({"result":[]})),
        (CHUNK, json!([hash(7), 0]), json!({"result":first})),
        (
            CHUNK,
            json!([hash(7), 1]),
            json!({"error":{"code":-32058,"message":"busy"}}),
        ),
        (CHUNK, json!([hash(7), 1]), json!({"result":second})),
    ])
    .await;
    assert!(matches!(
        client.canonical_block_range(7, 8).await,
        Err(WalletError::InvalidState(
            "canonical action-body digest mismatch"
        ))
    ));
    server.join().unwrap();
}
