//! The old join commands and mainnet share two DNS names, but cannot authenticate
//! each other. Stop before resolving those names or starting a reconnect loop.

use crate::{NetworkError, PeerIdentity};

// Pinned to the historical v0.11.8 release record in the regression below.
const PREMAINNET_CHAIN_ID: [u8; 32] = [
    0x7b, 0x7b, 0x08, 0x99, 0xd5, 0x44, 0x4f, 0xfd, 0x92, 0xc3, 0x8b, 0x38, 0x18, 0x8e, 0x9c, 0xe4,
    0xf8, 0x91, 0x91, 0x3c, 0xa7, 0xcc, 0xa8, 0x54, 0xfd, 0xca, 0xe0, 0xaa, 0x22, 0xca, 0x1b, 0x49,
];

fn shared_seed(endpoint: &str) -> bool {
    let endpoint = endpoint.trim();
    let host = endpoint.split_once(':').map_or(endpoint, |(host, _)| host);
    let host = host.strip_suffix('.').unwrap_or(host);
    host.eq_ignore_ascii_case("hegemon.pauli.group")
        || host.eq_ignore_ascii_case("devnet.hegemonprotocol.com")
}

pub(super) fn check<'a>(
    identity: &PeerIdentity,
    mut endpoints: impl Iterator<Item = &'a String>,
) -> Result<(), NetworkError> {
    if matches!(identity.network_context, None | Some(PREMAINNET_CHAIN_ID))
        && endpoints.any(|endpoint| shared_seed(endpoint))
    {
        return Err(NetworkError::Handshake(
            "Legacy and v0.11 pre-mainnet cannot use the public mainnet seeds. Use private peers for the old chain or follow docs/releases/V0.12.md for explicit mainnet setup with a separate data directory.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_id(record: &str) -> [u8; 32] {
        let record: serde_json::Value = serde_json::from_str(record).unwrap();
        let hex = record["chain_id"].as_str().unwrap();
        hex::decode(hex.strip_prefix("0x").unwrap_or(hex))
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn retired_contexts_reject_only_the_shared_seed_names() {
        let old = chain_id(include_str!(
            "../../../config/testnet/0.11/release-v0118.json"
        ));
        assert_eq!(old, PREMAINNET_CHAIN_ID);
        for identity in [
            PeerIdentity::generate(b"legacy"),
            PeerIdentity::generate_for_network(b"pre-mainnet", old),
        ] {
            let private = [
                "localhost:30333",
                "127.0.0.1:30333",
                "[::1]:30333",
                "10.1.2.3:30333",
                "my.hegemon.pauli.group",
                "devnet.hegemonprotocol.com.example:30333",
            ]
            .map(String::from);
            assert!(check(&identity, private.iter()).is_ok());
            assert!(check(&identity, std::iter::empty()).is_ok());
            for name in [
                "hegemon.pauli.group",
                "hegemon.pauli.group:30333",
                " HEGEMON.Pauli.Group.:30334 ",
                "devnet.hegemonprotocol.com.",
                "devnet.hegemonprotocol.com:30333",
                "DEVNET.HEGEMONPROTOCOL.COM.:31333",
            ] {
                let endpoint = name.to_owned();
                let mixed = private.iter().chain(std::iter::once(&endpoint));
                assert!(
                    matches!(check(&identity, mixed), Err(NetworkError::Handshake(_))),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn mainnet_and_other_scoped_networks_keep_their_endpoint_policy() {
        let mainnet = chain_id(include_str!("../../../config/mainnet/0.12/smzl.pins.json"));
        let public = [
            "hegemon.pauli.group:30333",
            "devnet.hegemonprotocol.com:30333",
        ]
        .map(String::from);
        for context in [mainnet, [42; 32]] {
            let identity = PeerIdentity::generate_for_network(b"scoped", context);
            assert!(check(&identity, public.iter()).is_ok());
        }
    }
}
