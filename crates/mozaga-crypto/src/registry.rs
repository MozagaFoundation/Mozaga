//! Algorithm identifiers recorded in keystores, handshakes and release manifests.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AlgorithmId {
    Sha384 = 0x01,
    Shake256 = 0x02,
    Sha3 = 0x03,
    MlKem1024 = 0x10,
    FrodoKem976Shake = 0x11,
    X25519 = 0x12,
    ClassicMcEliece460896 = 0x13,
    MlDsa87 = 0x20,
    SlhDsaShake192f = 0x21,
    SlhDsaShake256s = 0x22,
    LmsSha256M32H10W8 = 0x23,
    Aes256Gcm = 0x30,
    Argon2id = 0x31,
    Plonky3GoldilocksArmoredPoseidon = 0x40,
}

impl AlgorithmId {
    pub const ALL: [Self; 14] = [
        Self::Sha384,
        Self::Shake256,
        Self::Sha3,
        Self::MlKem1024,
        Self::FrodoKem976Shake,
        Self::X25519,
        Self::ClassicMcEliece460896,
        Self::MlDsa87,
        Self::SlhDsaShake192f,
        Self::SlhDsaShake256s,
        Self::LmsSha256M32H10W8,
        Self::Aes256Gcm,
        Self::Argon2id,
        Self::Plonky3GoldilocksArmoredPoseidon,
    ];

    pub fn from_u8(v: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|a| *a as u8 == v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for a in AlgorithmId::ALL {
            assert!(seen.insert(a as u8));
            assert_eq!(AlgorithmId::from_u8(a as u8), Some(a));
        }
        assert_eq!(AlgorithmId::from_u8(0xff), None);
    }
}
