//! Trusted release constants for the isolated Hegemon-to-Sepolia bridge.
//! No action, RPC, manifest override, or wall clock can select an activation.
use super::{Address, LocalRoute, TESTNET_ROUTE};

pub const SOURCE: [u8; 32] = [
    0xd9, 0xab, 0x92, 0x9d, 0x4e, 0x62, 0x11, 0x4b, 0x54, 0x36, 0xd2, 0x51, 0x9d, 0xbe, 0x90, 0x10,
    0x09, 0x86, 0xac, 0xd8, 0xbe, 0x07, 0xf3, 0x05, 0x0f, 0x35, 0x5a, 0xd1, 0x0c, 0x8a, 0x08, 0x5a,
];
pub const GENESIS: [u8; 32] = [
    0xe6, 0x6e, 0x96, 0x93, 0x7a, 0x9d, 0x6a, 0xce, 0x04, 0x50, 0x2e, 0xb6, 0xcc, 0x24, 0x26, 0x12,
    0xef, 0x3b, 0xe9, 0x46, 0xd2, 0x0f, 0x6c, 0xa7, 0xdb, 0x90, 0xdd, 0xba, 0x76, 0xa9, 0x76, 0xdb,
];
pub const MANIFEST: [u8; 64] = [
    0x84, 0xac, 0x43, 0x04, 0x5d, 0x06, 0x6d, 0x61, 0xae, 0xfc, 0xe2, 0x37, 0xad, 0x4d, 0x8a, 0x64,
    0xd4, 0xb1, 0xce, 0x4a, 0x58, 0xeb, 0xc4, 0x5d, 0xa8, 0x9a, 0x2b, 0xd4, 0x37, 0x01, 0xf8, 0xe6,
    0x52, 0x34, 0x4a, 0x66, 0xb8, 0xfb, 0x28, 0xaa, 0xac, 0xfd, 0x91, 0xfc, 0x22, 0x51, 0x5d, 0xff,
    0x7c, 0x9a, 0x8e, 0x0f, 0x1f, 0x72, 0x84, 0x1e, 0x57, 0x22, 0xe2, 0xe0, 0x31, 0xf2, 0xf1, 0xc5,
];
pub const SEPOLIA: u64 = 11_155_111;
pub const FIRST_MATURE: u64 = 121;
pub const END: u64 = 5_000_001;
pub const ANVIL_MANIFEST: [u8; 64] = [
    0xa8, 0x4e, 0xb3, 0x34, 0xd9, 0xa9, 0x0b, 0x36, 0xc0, 0xbd, 0xc9, 0x29, 0x26, 0x47, 0x37, 0x1d,
    0x07, 0xbb, 0x8c, 0x44, 0xae, 0x2f, 0x8a, 0xfa, 0x16, 0x04, 0x8c, 0x05, 0x59, 0x96, 0xaa, 0xee,
    0xf4, 0x58, 0x10, 0xfc, 0x0a, 0xe9, 0x5f, 0xba, 0xe4, 0xd0, 0xff, 0xee, 0x5e, 0x66, 0x10, 0x95,
    0x10, 0xaa, 0xcc, 0xd6, 0x84, 0xbf, 0xec, 0x09, 0x97, 0xdb, 0x38, 0x04, 0xd4, 0x95, 0x82, 0x49,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Activation {
    pub height: u64,
    pub settlement: Address,
    pub relation: [u8; 48],
}

// A reviewed source upgrade may replace this only after deployment verification
// and six finalized, timely checkpoint replacements. Never infer a fallback.
#[cfg(not(feature = "bridge-4c-sepolia"))]
pub const RELEASE: Option<Activation> = None;

#[cfg(feature = "bridge-4c-sepolia")]
pub const RELEASE: Option<Activation> = Some(Activation {
    height: 472,
    settlement: [
        0x60, 0x69, 0xda, 0xe9, 0x1c, 0x8d, 0x04, 0xb1, 0xc9, 0xb4, 0x09, 0xd9, 0x6d, 0xd9, 0x76,
        0xcb, 0xab, 0xd6, 0xaa, 0x7f,
    ],
    relation: [
        0x7b, 0x0f, 0x0b, 0x03, 0xe8, 0xc5, 0x88, 0x28, 0x24, 0xa9, 0xa1, 0xec, 0x76, 0x25, 0xa2,
        0x5e, 0x31, 0x30, 0xda, 0x26, 0xfc, 0x69, 0xdd, 0x64, 0x5e, 0x6f, 0x88, 0xf2, 0xf0, 0x0f,
        0x90, 0x79, 0xe9, 0x29, 0x4c, 0x89, 0x1e, 0x2a, 0x18, 0x3d, 0xed, 0xc0, 0x2a, 0xe8, 0x15,
        0x61, 0xb0, 0x13,
    ],
});

impl Activation {
    fn at(self, height: u64, relation: [u8; 48]) -> Option<LocalRoute> {
        if self.height < FIRST_MATURE
            || !(self.height..END).contains(&height)
            || self.settlement == [0; 20]
            || self.relation == [0; 48]
            || self.relation != relation
        {
            return None;
        }
        Some(LocalRoute {
            source: SOURCE,
            genesis: GENESIS,
            evm_chain_id: SEPOLIA,
            settlement: self.settlement,
        })
    }
}

/// Reevaluate this for the containing block on every branch, including replay.
pub fn dedicated(
    source: [u8; 32],
    genesis: [u8; 32],
    manifest: [u8; 64],
    height: u64,
    relation: [u8; 48],
) -> Option<LocalRoute> {
    if (source, genesis, manifest) != (SOURCE, GENESIS, MANIFEST) {
        return None;
    }
    RELEASE?.at(height, relation)
}

/// The wallet can also exercise the original Anvil fixture. A node must
/// separately require its isolated test build to authorize that fixture.
pub fn wallet(
    source: [u8; 32],
    genesis: [u8; 32],
    manifest: [u8; 64],
    height: u64,
    relation: [u8; 48],
) -> Option<LocalRoute> {
    if (source, genesis, manifest) == (TESTNET_ROUTE.source, TESTNET_ROUTE.genesis, ANVIL_MANIFEST)
    {
        return (FIRST_MATURE..END)
            .contains(&height)
            .then_some(TESTNET_ROUTE);
    }
    dedicated(source, genesis, manifest, height, relation)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(feature = "bridge-4c-sepolia")]
    fn pin_sepolia_boundary_and_relation() {
        let pin = RELEASE.unwrap();
        for n in [121, 471, 472, 473, 471, END - 1, END] {
            let route = dedicated(SOURCE, GENESIS, MANIFEST, n, pin.relation);
            assert_eq!(route.is_some(), (472..END).contains(&n));
            if let Some(r) = route {
                assert_eq!(r.evm_chain_id, 11155111);
                assert_eq!(r.settlement, pin.settlement);
                assert_eq!(wallet(SOURCE, GENESIS, MANIFEST, n, pin.relation), Some(r));
            }
        }
        for (src, gen, manifest, relation) in [
            ([0; 32], GENESIS, MANIFEST, pin.relation),
            (SOURCE, [0; 32], MANIFEST, pin.relation),
            (SOURCE, GENESIS, ANVIL_MANIFEST, pin.relation),
            (SOURCE, GENESIS, MANIFEST, [0; 48]),
        ] {
            assert_eq!(dedicated(src, gen, manifest, 472, relation), None);
        }
    }

    #[test]
    fn release_is_closed_and_the_boundary_is_reversible() {
        #[cfg(not(feature = "bridge-4c-sepolia"))]
        assert_eq!(RELEASE, None);
        for height in [0, 121, 500_000, END - 1] {
            assert_eq!(dedicated(SOURCE, GENESIS, MANIFEST, height, [1; 48]), None);
        }
        let s = Activation {
            height: 201,
            settlement: [5; 20],
            relation: [1; 48],
        };
        for height in [200, 201, 202, 200, 201, END - 1, END] {
            let route = s.at(height, [1; 48]);
            assert_eq!(route.is_some(), (201..END).contains(&height));
            if let Some(r) = route {
                assert_eq!(
                    (r.source, r.genesis, r.evm_chain_id, r.settlement),
                    (SOURCE, GENESIS, SEPOLIA, [5; 20])
                );
            }
        }
        assert!(s.at(201, [2; 48]).is_none());
        for invalid in [
            Activation { height: 120, ..s },
            Activation {
                settlement: [0; 20],
                ..s
            },
            Activation {
                relation: [0; 48],
                ..s
            },
        ] {
            assert!(invalid.at(201, invalid.relation).is_none());
        }
        assert!(wallet(
            TESTNET_ROUTE.source,
            TESTNET_ROUTE.genesis,
            ANVIL_MANIFEST,
            120,
            [1; 48]
        )
        .is_none());
        assert_eq!(
            wallet(
                TESTNET_ROUTE.source,
                TESTNET_ROUTE.genesis,
                ANVIL_MANIFEST,
                121,
                [1; 48]
            ),
            Some(TESTNET_ROUTE)
        );
    }
}
