//! Testnet-only native HGN deposits. The source validator supplies the route,
//! nullifiers and inclusion coordinates. No user-provided message is accepted.
use super::{bridge_payload_hash, hash48_with_domain, BridgeMessageV1, ChainId, MessageHash};
use alloc::vec::Vec;
pub mod schedule;

pub const MAX_MESSAGES: usize = 18;
pub const MAX_ATOMS: u64 = (1 << 56) - 1;
pub const APP_FAMILY: u16 = u16::from_le_bytes(*b"BD");
pub const ANVIL_CHAIN_ID: u64 = 31337;
const GOLDILOCKS: u64 = 0xffff_ffff_0000_0001;
pub type Address = [u8; 20];

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct LocalRoute {
    pub source: ChainId,
    pub genesis: [u8; 32],
    /// Consensus supplies the destination, never the payment or spend carrier.
    pub evm_chain_id: u64,
    pub settlement: Address,
}

/// Shared wallet and validator pins for the isolated Hegemon development
/// network and the first contract of Anvil's default deployer on chain 31337.
/// Never learn these from an untrusted transaction or destination claim.
pub const TESTNET_ROUTE: LocalRoute = LocalRoute {
    evm_chain_id: ANVIL_CHAIN_ID,
    source: [
        0xc7, 0x6f, 0x13, 0xd9, 0x08, 0xfd, 0x00, 0x4f, 0x83, 0x31, 0x4f, 0x75, 0x9a, 0xc4, 0x6a,
        0xc5, 0xcb, 0x8e, 0xcb, 0x66, 0xa5, 0x58, 0xfd, 0xc8, 0xd4, 0xd2, 0xf0, 0x13, 0xe8, 0x7b,
        0xfe, 0x86,
    ],
    genesis: [
        0x4a, 0x81, 0x5c, 0xc3, 0x65, 0x1a, 0x6c, 0x04, 0x2e, 0x6b, 0x08, 0x8b, 0x7a, 0xae, 0xba,
        0x73, 0xeb, 0x93, 0x28, 0x79, 0x2c, 0xd8, 0xbb, 0x24, 0x2a, 0x90, 0x9e, 0x1e, 0xab, 0x99,
        0xc2, 0x79,
    ],
    settlement: [
        0x5f, 0xbd, 0xb2, 0x31, 0x56, 0x78, 0xaf, 0xec, 0xb3, 0x67, 0xf0, 0x32, 0xd9, 0x3f, 0x64,
        0x2f, 0x64, 0x18, 0x0a, 0xa3,
    ],
};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Payment {
    pub recipient: Address,
    pub atoms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposit {
    route: LocalRoute,
    payment: Payment,
    tags: [MessageHash; 2],
}

fn evm(bytes: &[u8]) -> [u8; 32] {
    let mut padded = [0; 32];
    padded[32 - bytes.len()..].copy_from_slice(bytes);
    padded
}

impl Deposit {
    pub fn derive(
        route: LocalRoute,
        nullifiers: [[u64; 7]; 2],
        payment: Payment,
    ) -> Result<Self, &'static str> {
        if route.source == [0; 32]
            || route.genesis == [0; 32]
            || route.evm_chain_id == 0
            || route.settlement == [0; 20]
        {
            return Err("invalid testnet deposit route");
        }
        if payment.recipient == [0; 20] || !(1..=MAX_ATOMS).contains(&payment.atoms) {
            return Err("invalid deposit recipient or amount");
        }
        if nullifiers[0] == nullifiers[1] || nullifiers.iter().flatten().any(|&x| x >= GOLDILOCKS) {
            return Err("invalid deposit nullifiers");
        }
        let mut tags = nullifiers.map(|n| {
            let mut data = Vec::from(route.source);
            data.extend(route.genesis);
            for x in n {
                data.extend(x.to_le_bytes());
            }
            hash48_with_domain(b"hegemon.deposit.nullifier-v1", &[&data])
        });
        tags.sort_unstable();
        if tags[0] == [0; 48] || tags[0] == tags[1] {
            return Err("invalid deposit tags");
        }
        Ok(Self {
            route,
            payment,
            tags,
        })
    }

    fn identity(&self) -> Vec<u8> {
        let mut v = Vec::from(self.route.genesis);
        v.extend(self.tags[0]);
        v.extend(self.tags[1]);
        v.extend(0u16.to_le_bytes()); // one deposit per spend
        v.push(1); // EVM
        v
    }

    fn destination(&self) -> ChainId {
        evm(&self.route.evm_chain_id.to_be_bytes())
    }

    pub fn id(&self) -> MessageHash {
        let mut v = Vec::from(self.route.source);
        v.extend(self.identity());
        v.extend(self.destination());
        v.extend(evm(&self.route.settlement));
        hash48_with_domain(b"hegemon.deposit.id-v1", &[&v])
    }

    pub fn payload(&self) -> Vec<u8> {
        let mut v = Vec::from(*b"HGBDEP01");
        v.extend(self.identity());
        v.extend(evm(&self.route.settlement));
        v.extend(evm(&self.payment.recipient));
        v.extend(*b"HGN\0");
        v.extend(self.payment.atoms.to_le_bytes());
        v
    }

    pub fn intent(&self) -> MessageHash {
        let mut v = Vec::from(self.route.source);
        v.extend(self.destination());
        v.extend(APP_FAMILY.to_le_bytes());
        v.extend(self.id());
        v.extend(self.payload());
        hash48_with_domain(b"hegemon.deposit.intent-v1", &[&v])
    }

    pub fn message(&self, height: u64, index: usize) -> Result<BridgeMessageV1, &'static str> {
        if height == 0 || index >= MAX_MESSAGES {
            return Err("invalid deposit height or message index");
        }
        let payload = self.payload();
        Ok(BridgeMessageV1 {
            source_chain_id: self.route.source,
            destination_chain_id: self.destination(),
            app_family_id: APP_FAMILY,
            message_nonce: (u128::from(height) << 64) | index as u128,
            source_height: height,
            payload_hash: bridge_payload_hash(&payload),
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::bridge_message_root;
    const ROUTE: LocalRoute = LocalRoute {
        source: [0x10; 32],
        genesis: [0x20; 32],
        evm_chain_id: ANVIL_CHAIN_ID,
        settlement: [0x40; 20],
    };
    const PAY: Payment = Payment {
        recipient: [0x50; 20],
        atoms: 100_000_000,
    };
    const NOTES: [[u64; 7]; 2] = [[1, 2, 3, 4, 5, 6, 7], [11, 12, 13, 14, 15, 16, 17]];

    #[test]
    fn matches_local_evm_reference() {
        // hegemon-ethereum-bridge c94e604, rust/deposit, EVM chain 31337.
        let d = Deposit::derive(ROUTE, NOTES, PAY).unwrap();
        assert_eq!(d.payload().len(), 215);
        let m = d.message(100, 0).unwrap();
        assert_eq!(hex::encode(d.id()),"2e806713beaaebaa41413d7bb7ee83caceb627625407c0c4030c95aa95696e91038abf536ed35f146ab890774ec1460c");
        assert_eq!(hex::encode(d.intent()),"5b132b71cc2f6d7a8a2e1d7911d80cd84b7c682526aec5522cbd0f9aca3e4fee16a595d98270ee5af27fc98dd58993c7");
        assert_eq!(hex::encode(m.message_hash()),"edd7d37ccab774567dd583d1c986da948ba241055ca81ce71bc22e326ccead7ba9b46609f53c8c717575ff48a18c957c");
        assert_eq!(hex::encode(bridge_message_root(&[m])),"396ae059278c4c2915db38d723eef8239c3b9a4c01c4922fd86e1bfa28b73f319b89df18efcecd0eb7715bfa8dd6203e");
    }

    #[test]
    fn matches_sepolia_evm_reference() {
        // hegemon-ethereum-bridge ebd9cd4, evidence/m4/deposits.json, vector 0.
        let route = LocalRoute {
            evm_chain_id: 11_155_111,
            ..ROUTE
        };
        let d = Deposit::derive(route, NOTES, PAY).unwrap();
        let m = d.message(100, 0).unwrap();
        assert_eq!(m.destination_chain_id, evm(&[0xaa, 0x36, 0xa7]));
        assert_eq!(hex::encode(d.id()), "c6fa511ea2a723cb4426a095deb658f0bdb5e961f65aed7bc6c341e0e2e477d6261adc830221fdded28df75aa9618731");
        assert_eq!(hex::encode(d.intent()), "d2e6adb5a4931fba6db39522d25950e9f708162615528a9d85c2c42b2b7c592fb161f356d7d5f2f75983a0bcb465c91f");
        assert_eq!(hex::encode(m.message_hash()), "870fa320284253eda34c774e80a64e570e69aacc839320b27353bbf46b38c28aca8861b68cb3d9cf7cc43bf4a92367a9");
        assert_eq!(hex::encode(bridge_message_root(&[m])), "b53009adbffa35e29fa255002fd54f936e7eb1ea2322881ef451829d014d112b324b15890401ddc3b0ef6b9b8ca880fa");
    }

    #[test]
    fn stable_id_and_bound_payment() {
        let d = Deposit::derive(ROUTE, NOTES, PAY).unwrap();
        assert_eq!(
            d,
            Deposit::derive(ROUTE, [NOTES[1], NOTES[0]], PAY).unwrap()
        );
        let changed = Deposit::derive(ROUTE, NOTES, Payment { atoms: 1, ..PAY }).unwrap();
        assert_eq!(changed.id(), d.id());
        assert_ne!(changed.intent(), d.intent());
        assert_ne!(
            d.message(1, 0).unwrap().message_hash(),
            d.message(2, 17).unwrap().message_hash()
        );
        assert!(d.message(0, 0).is_err());
        assert!(d.message(1, 18).is_err());
    }

    #[test]
    fn rejects_invalid_terms() {
        assert!(Deposit::derive(
            LocalRoute {
                evm_chain_id: 0,
                ..ROUTE
            },
            NOTES,
            PAY
        )
        .is_err());
        for p in [
            Payment { atoms: 0, ..PAY },
            Payment {
                atoms: MAX_ATOMS + 1,
                ..PAY
            },
            Payment {
                recipient: [0; 20],
                ..PAY
            },
        ] {
            assert!(Deposit::derive(ROUTE, NOTES, p).is_err());
        }
        assert!(Deposit::derive(ROUTE, [NOTES[0]; 2], PAY).is_err());
        assert!(Deposit::derive(ROUTE, [NOTES[0], [GOLDILOCKS; 7]], PAY).is_err());
        assert!(Deposit::derive(
            LocalRoute {
                settlement: [0; 20],
                ..ROUTE
            },
            NOTES,
            PAY
        )
        .is_err());
    }
}
