use bech32::{self, FromBase32, ToBase32, Variant};
use serde::{Deserialize, Serialize};

use protocol_versioning::CRYPTO_SUITE_ETA;
use synthetic_crypto::{
    ml_kem::{MlKemPublicKey, ML_KEM_PUBLIC_KEY_LEN},
    traits::KemPublicKey,
};

use crate::error::WalletError;

const ADDRESS_HRP: &str = "shca";
// Version 4 did not carry the full authorization commitment. Never reinterpret it.
pub const POSEIDON2_V8_ADDRESS_VERSION: u8 = 5;
pub const POSEIDON2_V8_AUTH_EXTENSION_LEN: usize = 24;

const KEY_OFFSET: usize = 71 + POSEIDON2_V8_AUTH_EXTENSION_LEN;
const PAYLOAD_LEN: usize = KEY_OFFSET + ML_KEM_PUBLIC_KEY_LEN;
pub const ENCODED_ADDRESS_LEN: usize = ADDRESS_HRP.len() + 1 + (PAYLOAD_LEN * 8).div_ceil(5) + 6;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RecoveredRecipient")]
pub struct ShieldedAddress {
    pub version: u8,
    pub crypto_suite: u16,
    pub diversifier_index: u32,
    #[serde(with = "serde_bytes32")]
    pub pk_recipient: [u8; 32],
    #[serde(with = "serde_bytes32")]
    pub pk_auth: [u8; 32],
    #[serde(with = "serde_bytes24")]
    pub pk_auth_extension: [u8; POSEIDON2_V8_AUTH_EXTENSION_LEN],
    #[serde(with = "serde_mlkem_pk")]
    pub pk_enc: MlKemPublicKey,
}

/// Opaque historical note metadata. Its persisted field order is part of WalletState.
/// Decryption supplies no spend authorization and can never mint a payable address.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveredRecipient {
    pub(crate) version: u8,
    pub(crate) crypto_suite: u16,
    pub(crate) diversifier_index: u32,
    #[serde(with = "serde_bytes32")]
    pub(crate) pk_recipient: [u8; 32],
    #[serde(with = "serde_bytes32")]
    pub(crate) pk_auth: [u8; 32],
    #[serde(with = "serde_bytes24")]
    pub(crate) pk_auth_extension: [u8; POSEIDON2_V8_AUTH_EXTENSION_LEN],
    #[serde(with = "serde_mlkem_pk")]
    pub(crate) pk_enc: MlKemPublicKey,
}

impl From<ShieldedAddress> for RecoveredRecipient {
    fn from(a: ShieldedAddress) -> Self {
        Self {
            version: a.version,
            crypto_suite: a.crypto_suite,
            diversifier_index: a.diversifier_index,
            pk_recipient: a.pk_recipient,
            pk_auth: a.pk_auth,
            pk_auth_extension: a.pk_auth_extension,
            pk_enc: a.pk_enc,
        }
    }
}

impl RecoveredRecipient {
    // The generic note commitment may use an accumulator or policy key.
    // It supplies no owner's full address authorization.
    pub(crate) fn without_authority(a: ShieldedAddress) -> Self {
        Self {
            pk_auth: [0; 32],
            pk_auth_extension: [0; 24],
            ..Self::from(a)
        }
    }

    pub fn current_address(&self) -> Option<ShieldedAddress> {
        ShieldedAddress::try_from(self.clone()).ok()
    }
}

impl TryFrom<RecoveredRecipient> for ShieldedAddress {
    type Error = WalletError;
    fn try_from(r: RecoveredRecipient) -> Result<Self, Self::Error> {
        let a = Self {
            version: r.version,
            crypto_suite: r.crypto_suite,
            diversifier_index: r.diversifier_index,
            pk_recipient: r.pk_recipient,
            pk_auth: r.pk_auth,
            pk_auth_extension: r.pk_auth_extension,
            pk_enc: r.pk_enc,
        };
        a.validate()?;
        Ok(a)
    }
}

impl Serialize for ShieldedAddress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        RecoveredRecipient::from(self.clone()).serialize(serializer)
    }
}

#[cfg(test)]
impl Default for ShieldedAddress {
    fn default() -> Self {
        use synthetic_crypto::{ml_kem::MlKemKeyPair, traits::KemKeyPair};
        // Deliberately invalid, only for negative tests.
        let keypair = MlKemKeyPair::generate_deterministic(b"test-default-address");
        Self {
            version: POSEIDON2_V8_ADDRESS_VERSION,
            crypto_suite: CRYPTO_SUITE_ETA,
            diversifier_index: 0,
            pk_recipient: [0u8; 32],
            pk_auth: [0u8; 32],
            pk_auth_extension: [0u8; POSEIDON2_V8_AUTH_EXTENSION_LEN],
            pk_enc: keypair.public_key(),
        }
    }
}

impl ShieldedAddress {
    pub fn encode(&self) -> Result<String, WalletError> {
        let payload = self.to_bytes()?;
        bech32::encode(ADDRESS_HRP, payload.to_base32(), Variant::Bech32m)
            .map_err(|err| WalletError::AddressEncoding(err.to_string()))
    }

    pub fn decode(address: &str) -> Result<Self, WalletError> {
        if address.len() != ENCODED_ADDRESS_LEN || address.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(WalletError::AddressEncoding(
                "expected a canonical lowercase v5 address".into(),
            ));
        }
        let (hrp, data, variant) =
            bech32::decode(address).map_err(|err| WalletError::AddressEncoding(err.to_string()))?;
        if hrp != ADDRESS_HRP {
            return Err(WalletError::AddressEncoding(format!(
                "invalid HRP: expected {ADDRESS_HRP}, got {hrp}"
            )));
        }
        if variant != Variant::Bech32m {
            return Err(WalletError::AddressEncoding("unsupported variant".into()));
        }
        let bytes = Vec::<u8>::from_base32(&data)
            .map_err(|err| WalletError::AddressEncoding(err.to_string()))?;
        Self::from_bytes(&bytes)
    }

    pub fn validate(&self) -> Result<(), WalletError> {
        use transaction_circuit::smallwood_poseidon2_v8_coinbase::poseidon2_v8_words_from_canonical_bytes;
        if self.version != POSEIDON2_V8_ADDRESS_VERSION || self.crypto_suite != CRYPTO_SUITE_ETA {
            return Err(WalletError::AddressEncoding(
                "expected v5 address with suite 7".into(),
            ));
        }
        let recipient = poseidon2_v8_words_from_canonical_bytes(self.pk_recipient)
            .map_err(|_| WalletError::AddressEncoding("non-canonical V8 recipient key".into()))?;
        let authorization =
            poseidon2_v8_words_from_canonical_bytes(self.pk_auth).map_err(|_| {
                WalletError::AddressEncoding("non-canonical V8 authorization key".into())
            })?;
        if recipient == [0; 4] || authorization == [0; 4] {
            return Err(WalletError::AddressEncoding(
                "zero V8 recipient or authorization key".into(),
            ));
        }
        for chunk in self.pk_auth_extension.chunks_exact(8) {
            if u64::from_le_bytes(chunk.try_into().expect("eight-byte auth-extension limb"))
                >= transaction_circuit::constants::FIELD_MODULUS_U64
            {
                return Err(WalletError::AddressEncoding(
                    "non-canonical V8 authorization extension".into(),
                ));
            }
        }
        // MlKemPublicKey's only byte constructor checks all ML-KEM coefficients.
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, WalletError> {
        self.validate()?;
        let mut out = Vec::with_capacity(PAYLOAD_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.crypto_suite.to_le_bytes());
        out.extend_from_slice(&self.diversifier_index.to_le_bytes());
        out.extend_from_slice(&self.pk_recipient);
        out.extend_from_slice(&self.pk_auth);
        out.extend_from_slice(&self.pk_auth_extension);
        out.extend_from_slice(self.pk_enc.as_bytes());
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WalletError> {
        if bytes.len() != PAYLOAD_LEN {
            return Err(WalletError::AddressEncoding(format!(
                "expected {PAYLOAD_LEN} address bytes"
            )));
        }
        let a = Self {
            version: bytes[0],
            crypto_suite: u16::from_le_bytes(bytes[1..3].try_into().expect("suite")),
            diversifier_index: u32::from_le_bytes(bytes[3..7].try_into().expect("index")),
            pk_recipient: bytes[7..39].try_into().expect("recipient"),
            pk_auth: bytes[39..71].try_into().expect("authorization"),
            pk_auth_extension: bytes[71..KEY_OFFSET]
                .try_into()
                .expect("authorization extension"),
            pk_enc: MlKemPublicKey::from_bytes(&bytes[KEY_OFFSET..])
                .map_err(|err| WalletError::AddressEncoding(err.to_string()))?,
        };
        a.validate()?;
        Ok(a)
    }
}

mod serde_bytes24 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &[u8; 24], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 24], D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != 24 {
            return Err(serde::de::Error::custom("expected 24 bytes"));
        }
        let mut out = [0u8; 24];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

mod serde_bytes32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != 32 {
            return Err(serde::de::Error::custom("expected 32 bytes"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

mod serde_mlkem_pk {
    use serde::{Deserialize, Deserializer, Serializer};

    use synthetic_crypto::{
        ml_kem::{MlKemPublicKey, ML_KEM_PUBLIC_KEY_LEN},
        traits::KemPublicKey,
    };

    pub fn serialize<S>(value: &MlKemPublicKey, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(value.as_bytes())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<MlKemPublicKey, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != ML_KEM_PUBLIC_KEY_LEN {
            return Err(serde::de::Error::custom("invalid ML-KEM pk length"));
        }
        MlKemPublicKey::from_bytes(&bytes)
            .map_err(|_| serde::de::Error::custom("invalid ML-KEM key"))
    }
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use crate::keys::RootSecret;

    #[test]
    fn encode_decode_round_trip() {
        let mut rng = StdRng::seed_from_u64(99);
        let keys = RootSecret::from_rng(&mut rng).derive();
        let address = keys.address(7).unwrap().shielded_address();
        let encoded = address.encode().unwrap();
        let decoded = crate::address::ShieldedAddress::decode(&encoded).unwrap();
        assert_eq!(address, decoded);
    }

    #[test]
    fn decode_rejects_unknown_crypto_suite() {
        let mut rng = StdRng::seed_from_u64(42);
        let keys = RootSecret::from_rng(&mut rng).derive();
        let address = keys.address(1).unwrap().shielded_address();
        let mut bytes = address.to_bytes().unwrap();
        let mut suite = u16::from_le_bytes([bytes[1], bytes[2]]);
        suite = suite.wrapping_add(1);
        bytes[1..3].copy_from_slice(&suite.to_le_bytes());
        let result = crate::address::ShieldedAddress::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn repaired_address_round_trips_and_rejects_old_identity() {
        let mut rng = StdRng::seed_from_u64(101);
        let keys = RootSecret::from_rng(&mut rng).derive();
        let address = keys.poseidon2_v8_address(7).unwrap().shielded_address();
        let bytes = address.to_bytes().unwrap();
        assert_eq!(super::ShieldedAddress::from_bytes(&bytes).unwrap(), address);
        let mut old_identity = bytes.clone();
        old_identity[0] = 4;
        assert!(super::ShieldedAddress::from_bytes(&old_identity).is_err());
        old_identity.drain(71..95);
        assert!(super::ShieldedAddress::from_bytes(&old_identity).is_err());
        let mut noncanonical = bytes;
        noncanonical[71..79]
            .copy_from_slice(&transaction_circuit::constants::FIELD_MODULUS_U64.to_le_bytes());
        assert!(super::ShieldedAddress::from_bytes(&noncanonical).is_err());
    }
}
