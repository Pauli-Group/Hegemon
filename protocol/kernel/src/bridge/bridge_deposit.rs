//! Testnet-only native HGN deposits. The source validator supplies the route,
//! nullifiers and inclusion coordinates. No user-provided message is accepted.
use super::{bridge_payload_hash, hash48_with_domain, BridgeMessageV1, ChainId, MessageHash};
use alloc::vec::Vec;

pub const MAX_MESSAGES: usize = 18;
pub const MAX_ATOMS: u64 = (1 << 56) - 1;
pub const APP_FAMILY: u16 = u16::from_le_bytes(*b"BD");
pub const EVM_CHAIN: u64 = 31337;
const GOLDILOCKS: u64 = 0xffff_ffff_0000_0001;
pub type Address = [u8; 20];

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct LocalRoute {
    pub source: ChainId,
    pub genesis: [u8; 32],
    pub settlement: Address,
}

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
        if route.source == [0; 32] || route.genesis == [0; 32] || route.settlement == [0; 20] {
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

    pub fn id(&self) -> MessageHash {
        let mut v = Vec::from(self.route.source);
        v.extend(self.identity());
        v.extend(evm(&EVM_CHAIN.to_be_bytes()));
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
        v.extend(evm(&EVM_CHAIN.to_be_bytes()));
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
            destination_chain_id: evm(&EVM_CHAIN.to_be_bytes()),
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
