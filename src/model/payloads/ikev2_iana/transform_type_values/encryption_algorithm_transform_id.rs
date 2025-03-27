use super::TransformAttributeType;

/// Minimal size of an encoded [`EncryptionAlgorithmTransformId`].
const MIN_SIZE: usize = 2;

/// Encryption Algorithm Tranform ID
///
/// For Transform Type 1 [`super::TransformTypeValues::Encr`], the Transform IDs are defined in
/// this enum. Values are as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
///
/// Some encryption algorithms use key length as additional attribute. The transform attribute is
/// also en-/decoded, when the ID is parsed. Therefore, it is mandatory, that the Transform and the
/// Transform attributes are passed for en-/decoding.
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |Transform Type |   RESERVED    |          Transform ID         |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// ~                      Transform Attributes                     ~
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionAlgorithmTransformId {
    Reserved,
    // EncrDesIv64, Deprecated
    // EncrDes, Deprecated
    Encr3Des(u16), // 3DES has key length of either 112 or 168 bit
    // EncrRc5, Deprecated
    // EncrIdea, Deprecated
    // EncrCast, Deprecated
    // EncrBlowfish, Deprecated
    // Encr3Idea, Deprecated
    // EncrDesIv32, Deprecated
    EncrNull,
    EncrAesCbc(u16),
    EncrAesCtr(u16),
    EncrAesCcm8(u16),
    EncrAesCcm12(u16),
    EncrAesCcm16(u16),
    EncrAesGcm8(u16),
    EncrAesGcm12(u16),
    EncrAesGcm16(u16),
    EncrNullAuthAesGmac(u16),
    EncrCamelliaCbc(u16),
    EncrCamelliaCtr(u16),
    EncrCamelliaCcm8(u16),
    EncrCamelliaCcm12(u16),
    EncrCamelliaCcm16(u16),
    EncrChacha20Poly1305,
    EncrAesCcm8Iiv(u16),
    EncrAesGcm16Iiv(u16),
    EncrChacha20Poly1305Iiv,
    EncrKuznyechikMgmKtree,
    EncrMagmaMgmKtree,
    EncrKuznyechikMgmMacKtree,
    EncrMagmaMgmMacKtree,
    Unassigned,
    PrivateUse,
}

impl EncryptionAlgorithmTransformId {
    /// Calculates size in bytes.
    pub fn calc_size(self) -> usize {
        match self {
            Self::Reserved
            | Self::EncrNull
            | Self::EncrChacha20Poly1305
            | Self::EncrChacha20Poly1305Iiv
            | Self::EncrKuznyechikMgmKtree
            | Self::EncrMagmaMgmKtree
            | Self::EncrKuznyechikMgmMacKtree
            | Self::EncrMagmaMgmMacKtree
            | Self::PrivateUse
            | Self::Unassigned => MIN_SIZE,
            _ => MIN_SIZE + TransformAttributeType::from(self).calc_size(),
        }
    }
}

impl Into<Vec<u8>> for EncryptionAlgorithmTransformId {
    fn into(self) -> Vec<u8> {
        let mut ret_val: Vec<u8> = vec![];
        let transform_id: u16 = match self {
            Self::Reserved => 0,
            Self::Encr3Des(_) => 3,
            Self::EncrNull => 11,
            Self::EncrAesCbc(_) => 12,
            Self::EncrAesCtr(_) => 13,
            Self::EncrAesCcm8(_) => 14,
            Self::EncrAesCcm12(_) => 15,
            Self::EncrAesCcm16(_) => 16,
            Self::EncrAesGcm8(_) => 18,
            Self::EncrAesGcm12(_) => 19,
            Self::EncrAesGcm16(_) => 20,
            Self::EncrNullAuthAesGmac(_) => 21,
            Self::EncrCamelliaCbc(_) => 23,
            Self::EncrCamelliaCtr(_) => 24,
            Self::EncrCamelliaCcm8(_) => 25,
            Self::EncrCamelliaCcm12(_) => 26,
            Self::EncrCamelliaCcm16(_) => 27,
            Self::EncrChacha20Poly1305 => 28,
            Self::EncrAesCcm8Iiv(_) => 29,
            Self::EncrAesGcm16Iiv(_) => 30,
            Self::EncrChacha20Poly1305Iiv => 31,
            Self::EncrKuznyechikMgmKtree => 32,
            Self::EncrMagmaMgmKtree => 33,
            Self::EncrKuznyechikMgmMacKtree => 34,
            Self::EncrMagmaMgmMacKtree => 35,
            Self::PrivateUse => 1024,
            Self::Unassigned => 17,
        };
        ret_val.push((transform_id >> 8) as u8);
        ret_val.push((transform_id >> 0) as u8);
        let transform_attributes = TransformAttributeType::from(self);
        ret_val.append(&mut Into::<Vec<u8>>::into(transform_attributes));
        ret_val
    }
}

impl From<&[u8]> for EncryptionAlgorithmTransformId {
    fn from(value: &[u8]) -> Self {
        let transform_id = ((value[0] as u16) << 8) | value[1] as u16;
        match transform_id {
            0 | 10 | 22 => Self::Reserved,
            3 => {
                let mut key_length = 168;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::Encr3Des(key_length)
            }
            11 => Self::EncrNull,
            12 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesCbc(key_length)
            }
            13 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesCtr(key_length)
            }
            14 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesCcm8(key_length)
            }
            15 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesCcm12(key_length)
            }
            16 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesCcm16(key_length)
            }
            18 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesGcm8(key_length)
            }
            19 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesGcm12(key_length)
            }
            20 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesGcm16(key_length)
            }
            21 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrNullAuthAesGmac(key_length)
            }
            23 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrCamelliaCbc(key_length)
            }
            24 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrCamelliaCtr(key_length)
            }
            25 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrCamelliaCcm8(key_length)
            }
            26 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrCamelliaCcm12(key_length)
            }
            27 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrCamelliaCcm16(key_length)
            }
            28 => Self::EncrChacha20Poly1305,
            29 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesCcm8Iiv(key_length)
            }
            30 => {
                let mut key_length = 128;
                let transform_attributes = TransformAttributeType::from(&value[2..]);
                if let TransformAttributeType::KeyLength(length) = transform_attributes {
                    key_length = length;
                }
                Self::EncrAesGcm16Iiv(key_length)
            }
            31 => Self::EncrChacha20Poly1305Iiv,
            32 => Self::EncrKuznyechikMgmKtree,
            33 => Self::EncrMagmaMgmKtree,
            34 => Self::EncrKuznyechikMgmMacKtree,
            35 => Self::EncrMagmaMgmMacKtree,
            1024..=65535 => Self::PrivateUse,
            _ => Self::Unassigned,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encr_reserved_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0000_0000];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::Reserved)
        )
    }
    #[test]
    fn encr_3des_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0000_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1010_1000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::Encr3Des(168))
        )
    }
    #[test]
    fn encr_null_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0000_1011];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrNull)
        )
    }
    #[test]
    fn encr_aes_cbc_128_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0, 12, 128, 14, 0, 128];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesCbc(128))
        )
    }
    #[test]
    fn encr_aes_cbc_256_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0, 12, 128, 14, 1, 0];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesCbc(256))
        )
    }
    #[test]
    fn encr_aes_ctr_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0000_1101,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesCtr(128))
        )
    }
    #[test]
    fn encr_aes_ccm_8_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0000_1110,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesCcm8(128))
        )
    }
    #[test]
    fn encr_aes_ccm_12_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0000_1111,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesCcm12(128))
        )
    }
    #[test]
    fn encr_aes_ccm_16_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_0000,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesCcm16(128))
        )
    }
    #[test]
    fn encr_aes_gcm_8_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_0010,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesGcm8(128))
        )
    }
    #[test]
    fn encr_aes_gcm_12_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesGcm12(128))
        )
    }
    #[test]
    fn encr_aes_gcm_16_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_0100,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesGcm16(128))
        )
    }
    #[test]
    fn encr_null_auth_aes_gmac_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_0101,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrNullAuthAesGmac(128))
        )
    }
    #[test]
    fn encr_camellia_cbc_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_0111,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrCamelliaCbc(128))
        )
    }
    #[test]
    fn encr_camellia_ctr_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_1000,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrCamelliaCtr(128))
        )
    }
    #[test]
    fn encr_camellia_ccm_8_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_1001,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrCamelliaCcm8(128))
        )
    }
    #[test]
    fn encr_camellia_ccm_12_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_1010,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrCamelliaCcm12(128))
        )
    }
    #[test]
    fn encr_camellia_ccm_16_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_1011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrCamelliaCcm16(128))
        )
    }
    #[test]
    fn encr_chacha20_poly1305_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0001_1100];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrChacha20Poly1305)
        )
    }
    #[test]
    fn encr_aes_ccm_8_iiv_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_1101,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesCcm8Iiv(128))
        )
    }
    #[test]
    fn encr_aes_gcm_16_iiv_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0000,
            0b0001_1110,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrAesGcm16Iiv(128))
        )
    }
    #[test]
    fn encr_chacha20_poly1305_iiv_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0001_1111];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrChacha20Poly1305Iiv)
        )
    }
    #[test]
    fn encr_kuznyechik_mgm_ktree_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0010_0000];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrKuznyechikMgmKtree)
        )
    }
    #[test]
    fn encr_magma_mgm_ktree_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0010_0001];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrMagmaMgmKtree)
        )
    }
    #[test]
    fn encr_kuznyechik_mgm_mac_ktree_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0010_0010];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrKuznyechikMgmMacKtree)
        )
    }
    #[test]
    fn encr_magma_mgm_mac_ktree_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0010_0011];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::EncrMagmaMgmMacKtree)
        )
    }
    #[test]
    fn private_use_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0100, 0b0000_0000];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::PrivateUse)
        )
    }
    #[test]
    fn unassigned_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0001_0001];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(EncryptionAlgorithmTransformId::Unassigned)
        )
    }

    #[test]
    fn encr_reserved_0_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0000_0000];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::Reserved
        )
    }
    #[test]
    fn encr_reserved_10_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0000_1010];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::Reserved
        )
    }
    #[test]
    fn encr_reserved_22_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0001_0110];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::Reserved
        )
    }
    #[test]
    fn encr_3des_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0000_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1010_1000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::Encr3Des(168)
        )
    }
    #[test]
    fn encr_null_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0000_1011];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrNull
        )
    }
    #[test]
    fn encr_aes_cbc_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0000_1100,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesCbc(128)
        )
    }
    #[test]
    fn encr_aes_ctr_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0000_1101,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesCtr(128)
        )
    }
    #[test]
    fn encr_aes_ccm_8_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0000_1110,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesCcm8(128)
        )
    }
    #[test]
    fn encr_aes_ccm_12_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0000_1111,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesCcm12(128)
        )
    }
    #[test]
    fn encr_aes_ccm_16_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_0000,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesCcm16(128)
        )
    }
    #[test]
    fn encr_aes_gcm_8_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_0010,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesGcm8(128)
        )
    }
    #[test]
    fn encr_aes_gcm_12_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesGcm12(128)
        )
    }
    #[test]
    fn encr_aes_gcm_16_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_0100,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesGcm16(128)
        )
    }
    #[test]
    fn encr_null_auth_aes_gmac_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_0101,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrNullAuthAesGmac(128)
        )
    }
    #[test]
    fn encr_camellia_cbc_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_0111,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrCamelliaCbc(128)
        )
    }
    #[test]
    fn encr_camellia_ctr_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_1000,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrCamelliaCtr(128)
        )
    }
    #[test]
    fn encr_camellia_ccm_8_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_1001,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrCamelliaCcm8(128)
        )
    }
    #[test]
    fn encr_camellia_ccm_12_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_1010,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrCamelliaCcm12(128)
        )
    }
    #[test]
    fn encr_camellia_ccm_16_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_1011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrCamelliaCcm16(128)
        )
    }
    #[test]
    fn encr_chacha20_poly1305_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0001_1100];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrChacha20Poly1305
        )
    }
    #[test]
    fn encr_aes_ccm_8_iiv_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_1101,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesCcm8Iiv(128)
        )
    }
    #[test]
    fn encr_aes_gcm_16_iiv_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0000,
            0b0001_1110,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1000_0000,
        ];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrAesGcm16Iiv(128)
        )
    }
    #[test]
    fn encr_chacha20_poly1305_iiv_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0001_1111];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrChacha20Poly1305Iiv
        )
    }
    #[test]
    fn encr_kuznyechik_mgm_ktree_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0010_0000];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrKuznyechikMgmKtree
        )
    }
    #[test]
    fn encr_magma_mgm_ktree_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0010_0001];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrMagmaMgmKtree
        )
    }
    #[test]
    fn encr_kuznyechik_mgm_mac_ktree_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0010_0010];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrKuznyechikMgmMacKtree
        )
    }
    #[test]
    fn encr_magma_mgm_mac_ktree_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0010_0011];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::EncrMagmaMgmMacKtree
        )
    }
    #[test]
    fn private_use_min_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0100, 0b0000_0000];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::PrivateUse
        )
    }
    #[test]
    fn private_use_max_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b1111_1111, 0b1111_1111];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::PrivateUse
        )
    }
    #[test]
    fn unassigned_17_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0000_1001];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::Unassigned
        )
    }
    #[test]
    fn unassigned_min_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0010_0100];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::Unassigned
        )
    }
    #[test]
    fn unassigned_max_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0001, 0b1111_1111];
        assert_eq!(
            EncryptionAlgorithmTransformId::from(VALUE),
            EncryptionAlgorithmTransformId::Unassigned
        )
    }
    #[test]
    fn unassigned_calculates_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::Unassigned.calc_size()
        )
    }
    #[test]
    fn encrnull_calculates_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::EncrNull.calc_size()
        )
    }
    #[test]
    fn encrchacha20poly1305iiv_calculates_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::EncrChacha20Poly1305.calc_size()
        )
    }
    #[test]
    fn encrkuznyechikmgmktree_calcualtes_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::EncrKuznyechikMgmKtree.calc_size()
        )
    }
    #[test]
    fn encrmagmamgmktree_calculates_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::EncrMagmaMgmKtree.calc_size()
        )
    }
    #[test]
    fn encrkuznyechikmgmmacktree_calculates_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::EncrKuznyechikMgmMacKtree.calc_size()
        )
    }
    #[test]
    fn encrmagmamgmmacktree_calculates_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::EncrMagmaMgmMacKtree.calc_size()
        )
    }
    #[test]
    fn privateuse_calculates_correct_size() {
        const EXPECTED: usize = MIN_SIZE;
        assert_eq!(
            EXPECTED,
            EncryptionAlgorithmTransformId::PrivateUse.calc_size()
        )
    }

    #[test]
    fn encr3des_calculates_correct_siue() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::Encr3Des(112).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::Encr3Des(112).calc_size()
        )
    }
    #[test]
    fn encraescbc_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesCbc(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesCbc(256).calc_size()
        )
    }
    #[test]
    fn encraesctr_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesCtr(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesCtr(256).calc_size()
        )
    }
    #[test]
    fn encraesccm8_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesCcm8(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesCcm8(256).calc_size()
        )
    }
    #[test]
    fn encraesccm12_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesCcm12(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesCcm12(256).calc_size()
        )
    }
    #[test]
    fn encraesccm16_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesCcm16(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesCcm16(256).calc_size()
        )
    }
    #[test]
    fn encraesgcm8_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesGcm8(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesGcm8(256).calc_size()
        )
    }
    #[test]
    fn encraesgcm12_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesGcm12(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesGcm12(256).calc_size()
        )
    }
    #[test]
    fn encraesgcm16_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesGcm16(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesGcm16(256).calc_size()
        )
    }
    #[test]
    fn encrnullauthaesgmac_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrNullAuthAesGmac(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrNullAuthAesGmac(256).calc_size()
        )
    }
    #[test]
    fn encrcamelliacbc_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrCamelliaCbc(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrCamelliaCbc(256).calc_size()
        )
    }
    #[test]
    fn encrcamelliactr_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrCamelliaCtr(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrCamelliaCtr(256).calc_size()
        )
    }
    #[test]
    fn encrcamelliaccm8_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrCamelliaCcm8(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrCamelliaCcm8(256).calc_size()
        )
    }
    #[test]
    fn encrcamelliaccm12_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrCamelliaCcm12(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrCamelliaCcm12(256).calc_size()
        )
    }
    #[test]
    fn encrcamelliaccm16_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrCamelliaCcm16(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrCamelliaCcm16(256).calc_size()
        )
    }
    #[test]
    fn encraesccm8iiv_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesCcm8Iiv(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesCcm8Iiv(256).calc_size()
        )
    }
    #[test]
    fn encraesgcm16iiv_calculates_correct_size() {
        let encoded: Vec<u8> = EncryptionAlgorithmTransformId::EncrAesGcm16Iiv(256).into();
        let expected = encoded.len();
        assert_eq!(
            expected,
            EncryptionAlgorithmTransformId::EncrAesGcm16Iiv(256).calc_size()
        )
    }
}
