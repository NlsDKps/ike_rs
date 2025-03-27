use super::LastSubstruc;
use crate::model::payloads::ikev2_iana::TransformTypeValues;
use crate::model::payloads::RESERVED;

/// Minimal size of an encoded [`Transform`] in bytes.
const MIN_SIZE: usize = 4;

/// Transform Substructure
///
/// ```text
///                      1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | Last Substruc |   RESERVED    |        Transform Length       |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// ~                      Transform Type Values                    ~
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transform {
    /// Last Substruc (1 octet)
    ///
    /// Specifies whether or not this is the last Transform Substructure in the Proposal.
    last_substruc: LastSubstruc,

    /// Transform
    ///
    /// This element contains the [TransformTypeValues]
    transform: TransformTypeValues,
}

impl Transform {
    /// Constructor
    ///
    /// Builds Transform structure from given values, calculates transform length on construction.
    pub const fn new(last_substruc: LastSubstruc, transform: TransformTypeValues) -> Self {
        Self {
            last_substruc,
            transform,
        }
    }

    pub fn last_substruc(&self) -> LastSubstruc {
        self.last_substruc
    }

    pub fn calc_size(&self) -> usize {
        MIN_SIZE + self.transform.calc_size()
    }
}

impl Into<Vec<u8>> for Transform {
    fn into(self) -> Vec<u8> {
        let mut ret_val = vec![];
        ret_val.push(self.last_substruc.into());
        ret_val.push(RESERVED);
        ret_val.push(0b0000_0000);
        ret_val.push(0b0000_0000);
        ret_val.append(&mut Into::<Vec<u8>>::into(self.transform));

        let transform_length = ret_val.len() as u16;
        ret_val[2] = (transform_length >> 8) as u8;
        ret_val[3] = (transform_length >> 0) as u8;

        ret_val
    }
}

impl From<&[u8]> for Transform {
    fn from(value: &[u8]) -> Self {
        let last_substruc = value[0] as u8;
        println!("value[2] = {}, value[3] =  {}", value[2], value[3]);
        let transform_length = ((value[2] as usize) << 8) | value[3] as usize;
        println!("Transform length: {transform_length}");
        let transform = &value[4..transform_length];
        Self {
            last_substruc: LastSubstruc::from(last_substruc),
            transform: TransformTypeValues::from(transform),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::payloads::ikev2_iana::EncryptionAlgorithmTransformId;
    use crate::model::payloads::ikev2_iana::ExtendedSequenceNumbersTransformId;
    use crate::model::payloads::ikev2_iana::IntegrityAlgorithmTransformId;

    const LAST_SUBSTRUC_LAST: LastSubstruc = LastSubstruc::LastSubstruc;
    const LAST_SUBSTRUC_AVAILABLE: LastSubstruc = LastSubstruc::TransformAvailable;
    const TRANSFORM_ENC: TransformTypeValues =
        TransformTypeValues::Encr(EncryptionAlgorithmTransformId::Encr3Des(168));
    const TRANSFORM_INTEGRITY: TransformTypeValues =
        TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthAes256Gmac);

    #[test]
    fn new_builds_valid() {
        let transform = Transform::new(LAST_SUBSTRUC_LAST, TRANSFORM_ENC);
        let expected = Transform {
            last_substruc: LAST_SUBSTRUC_LAST,
            transform: TRANSFORM_ENC,
        };
        assert_eq!(transform, expected)
    }

    #[test]
    fn correctly_encodes_last_substruc_encr_algo_3des() {
        let expected: Vec<u8> = vec![0, 0, 0, 12, 1, 0, 0, 3, 128, 14, 0, 168];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_LAST,
            transform: TRANSFORM_ENC,
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_not_last_substruc_encr_algo_3des() {
        let expected: Vec<u8> = vec![3, 0, 0, 12, 1, 0, 0, 3, 128, 14, 0, 168];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TRANSFORM_ENC,
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_not_last_substruc_encr_algo_aes_cbc_128() {
        let expected: Vec<u8> = vec![3, 0, 0, 12, 1, 0, 0, 12, 128, 14, 0, 128];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(128)),
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_not_last_substruc_encr_algo_aes_cbc_192() {
        let expected: Vec<u8> = vec![3, 0, 0, 12, 1, 0, 0, 12, 128, 14, 0, 192];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(192)),
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_not_last_substruc_encr_algo_aes_cbc_256() {
        let expected: Vec<u8> = vec![3, 0, 0, 12, 1, 0, 0, 12, 128, 14, 1, 0];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(256)),
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_last_substruc_integrity_algo() {
        let expected: Vec<u8> = vec![0, 0, 0, 8, 3, 0, 0, 11];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_LAST,
            transform: TRANSFORM_INTEGRITY,
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_not_last_substruc_integrity_hmacsha1_96() {
        let expected: Vec<u8> = vec![3, 0, 0, 8, 3, 0, 0, 2];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthHmacSha1_96),
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_not_last_substruc_integrity_aesxcbc96() {
        let expected: Vec<u8> = vec![3, 0, 0, 8, 3, 0, 0, 5];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthAesXcbc96),
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_not_last_substruc_extended_sequence_numbers() {
        let expected: Vec<u8> = vec![3, 0, 0, 8, 5, 0, 0, 1];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TransformTypeValues::Esn(
                ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers,
            ),
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_encodes_last_substruc_no_extended_sequence_numbers() {
        let expected: Vec<u8> = vec![0, 0, 0, 8, 5, 0, 0, 0];
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_LAST,
            transform: TransformTypeValues::Esn(
                ExtendedSequenceNumbersTransformId::NoExtendedSequenceNumbers,
            ),
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(transform))
    }

    #[test]
    fn correctly_decodes_last_substruc_encr_3des() {
        const EXAMPLE: &'static [u8] = &[
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_1100,
            0b0000_0001,
            0b0000_0000,
            0b0000_0000,
            0b0000_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1010_1000,
        ];
        let expected = Transform {
            last_substruc: LAST_SUBSTRUC_LAST,
            transform: TRANSFORM_ENC,
        };
        assert_eq!(expected, Transform::from(EXAMPLE))
    }

    #[test]
    fn correctly_decodes_not_last_substruc_encr_3des() {
        const EXAMPLE: &'static [u8] = &[
            0b0000_0011,
            0b0000_0000,
            0b0000_0000,
            0b0000_1100,
            0b0000_0001,
            0b0000_0000,
            0b0000_0000,
            0b0000_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1010_1000,
        ];
        let expected = Transform {
            last_substruc: LAST_SUBSTRUC_AVAILABLE,
            transform: TRANSFORM_ENC,
        };
        assert_eq!(expected, Transform::from(EXAMPLE))
    }

    #[test]
    fn correctly_decodes_last_substruc_integ() {
        const EXAMPLE: &'static [u8] = &[
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_1000,
            0b0000_0011,
            0b0000_0000,
            0b0000_0000,
            0b0000_1011,
        ];
        let expected = Transform {
            last_substruc: LAST_SUBSTRUC_LAST,
            transform: TRANSFORM_INTEGRITY,
        };
        assert_eq!(expected, Transform::from(EXAMPLE))
    }

    #[test]
    fn correctly_calculates_size() {
        let transform = Transform {
            last_substruc: LAST_SUBSTRUC_LAST,
            transform: TRANSFORM_INTEGRITY,
        };
        let len = Into::<Vec<u8>>::into(transform).len();
        assert_eq!(len, transform.calc_size())
    }
}
