pub mod encryption_algorithm_transform_id;
pub mod extended_sequence_numbers_transform_id;
pub mod integrity_algorithm_transform_id;
pub mod key_exchange_method_transform_id;
pub mod pseudorandom_function_transform_id;
pub mod transform_attribute_type;

use self::encryption_algorithm_transform_id::EncryptionAlgorithmTransformId;
use self::extended_sequence_numbers_transform_id::ExtendedSequenceNumbersTransformId;
use self::integrity_algorithm_transform_id::IntegrityAlgorithmTransformId;
use self::key_exchange_method_transform_id::KeyExchangeMethodTransformId;
use self::pseudorandom_function_transform_id::PseudoRandomFunctionTransformId;
use self::transform_attribute_type::TransformAttributeType;
use crate::model::payloads::RESERVED;

/// Minimal size of an encoded [`TransformTypeValues`] in bytes.
const MIN_SIZE: usize = 2;

/// Transform Type Values as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
///
/// The transform type is encoded in IKE based on the following rules, where the Transform Type
/// holds information on the transform being specified in the given Transform Substructure. The
/// field Transform ID holds information on the specific instance of the Transform Type being
/// proposed.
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
///
/// * Transform Type (1 octet) - The type of transform specified in the Transform Substructure.
/// * RESERVED (1 octet) - MUST be sent as zero; MUST be ignored on receipt.
/// * Transform ID (2 octets) - The specific instance of the Transform Type being proposed
/// * Transform Attributes (variable length) - Additional attributes used to provide additional
///   information of for the specific transform type. For more information see
///   [TransformAttributeType].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransformTypeValues {
    /// Reserved [RFC7296]
    Reserved,

    /// Encryption Algorithm (IKE and ESP)
    Encr(EncryptionAlgorithmTransformId),

    /// Pseudo-random Function (IKE)
    Prf(PseudoRandomFunctionTransformId),

    /// Integrity Algorithm (IKE, AH, optional in ESP)
    Integ(IntegrityAlgorithmTransformId),

    /// Key Exchange Method (IKE, optional in AH & ESP)
    Ke(KeyExchangeMethodTransformId),

    /// Extended Sequence Numbers (AH and ESP)
    Esn(ExtendedSequenceNumbersTransformId),

    /// Additional Key Exchange 1 (optional in IKE, AH, ESP)
    Addke1,

    /// Additional Key Exchange 2 (optional in IKE, AH, ESP)
    Addke2,

    /// Additional Key Exchange 3 (optional in IKE, AH, ESP)
    Addke3,

    /// Additional Key Exchange 4 (optional in IKE, AH, ESP)
    Addke4,

    /// Additional Key Exchange 5 (optional in IKE, AH, ESP)
    Addke5,

    /// Additional Key Exchange 6 (optional in IKE, AH, ESP)
    Addke6,

    /// Additional Key Exchange 7 (optional in IKE, AH, ESP)
    Addke7,

    /// Unassigned
    Unassigned,

    /// Private use
    PrivateUse,
}

impl TransformTypeValues {
    /// Calculates size in bytes.
    pub fn calc_size(&self) -> usize {
        match self {
            Self::Encr(id) => MIN_SIZE + id.calc_size(),
            _ => MIN_SIZE + 2,
        }
    }
}

impl Into<Vec<u8>> for TransformTypeValues {
    fn into(self) -> Vec<u8> {
        let mut ret_val = vec![];
        match self {
            Self::Reserved => ret_val.push(0),
            Self::Encr(_) => ret_val.push(1),
            Self::Prf(_) => ret_val.push(2),
            Self::Integ(_) => ret_val.push(3),
            Self::Ke(_) => ret_val.push(4),
            Self::Esn(_) => ret_val.push(5),
            Self::Addke1 => ret_val.push(6),
            Self::Addke2 => ret_val.push(7),
            Self::Addke3 => ret_val.push(8),
            Self::Addke4 => ret_val.push(9),
            Self::Addke5 => ret_val.push(10),
            Self::Addke6 => ret_val.push(11),
            Self::Addke7 => ret_val.push(12),
            Self::Unassigned => ret_val.push(13),
            Self::PrivateUse => ret_val.push(255),
        }
        ret_val.push(RESERVED);
        match self {
            Self::Encr(transform_id) => {
                ret_val.append(&mut Into::<Vec<u8>>::into(transform_id));
            }
            Self::Prf(transform_id) => {
                let transform_id: u16 = transform_id.into();
                ret_val.push((transform_id >> 8) as u8);
                ret_val.push((transform_id >> 0) as u8);
            }
            Self::Integ(transform_id) => {
                let transform_id: u16 = transform_id.into();
                ret_val.push((transform_id >> 8) as u8);
                ret_val.push((transform_id >> 0) as u8);
            }
            Self::Ke(transform_id) => {
                let transform_id: u16 = transform_id.into();
                ret_val.push((transform_id >> 8) as u8);
                ret_val.push((transform_id >> 0) as u8);
            }
            Self::Esn(transform_id) => {
                let transform_id: u16 = transform_id.into();
                ret_val.push((transform_id >> 8) as u8);
                ret_val.push((transform_id >> 0) as u8);
            }
            _ => (),
        }
        ret_val
    }
}

impl From<&[u8]> for TransformTypeValues {
    fn from(value: &[u8]) -> Self {
        let transform_id = ((value[2] as u16) << 8) | value[3] as u16;
        match value[0] {
            0 => Self::Reserved,
            1 => Self::Encr(EncryptionAlgorithmTransformId::from(&value[2..])),
            2 => Self::Prf(PseudoRandomFunctionTransformId::from(transform_id)),
            3 => Self::Integ(IntegrityAlgorithmTransformId::from(transform_id)),
            4 => Self::Ke(KeyExchangeMethodTransformId::from(transform_id)),
            5 => Self::Esn(ExtendedSequenceNumbersTransformId::from(transform_id)),
            6 => Self::Addke1,
            7 => Self::Addke2,
            8 => Self::Addke3,
            9 => Self::Addke4,
            10 => Self::Addke5,
            11 => Self::Addke6,
            12 => Self::Addke7,
            13..=240 => Self::Unassigned,
            241..=255 => Self::PrivateUse,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0000, 0b0000_0000];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::Reserved)
        )
    }
    #[test]
    fn encr_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![
            0b0000_0001,
            0b0000_0000,
            0b0000_0000,
            0b0000_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1010_1000,
        ];

        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::Encr(
                EncryptionAlgorithmTransformId::Encr3Des(168)
            ))
        )
    }
    #[test]
    fn prf_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0010, 0b0000_0000, 0b0000_0000, 0b0000_0010];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::Prf(
                PseudoRandomFunctionTransformId::PrfHmacSha1
            ))
        )
    }
    #[test]
    fn integ_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0011, 0b0000_0000, 0b0000_0000, 0b0000_0010];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::Integ(
                IntegrityAlgorithmTransformId::AuthHmacSha1_96
            ))
        )
    }
    #[test]
    fn ke_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0100, 0b0000_0000, 0b0000_0000, 0b0000_0010];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::Ke(
                KeyExchangeMethodTransformId::Ke1024BitModpGroup
            ))
        )
    }
    #[test]
    fn esn_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0101, 0b0000_0000, 0b0000_0000, 0b0000_0001];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::Esn(
                ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers
            ))
        )
    }
    #[test]
    fn addke1_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0110, 0b0000_0000];
        assert_eq!(expected, Into::<Vec<u8>>::into(TransformTypeValues::Addke1))
    }
    #[test]
    fn addke2_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_0111, 0b0000_0000];
        assert_eq!(expected, Into::<Vec<u8>>::into(TransformTypeValues::Addke2))
    }
    #[test]
    fn addke3_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_1000, 0b0000_0000];
        assert_eq!(expected, Into::<Vec<u8>>::into(TransformTypeValues::Addke3))
    }
    #[test]
    fn addke4_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_1001, 0b0000_0000];
        assert_eq!(expected, Into::<Vec<u8>>::into(TransformTypeValues::Addke4))
    }
    #[test]
    fn addke5_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_1010, 0b0000_0000];
        assert_eq!(expected, Into::<Vec<u8>>::into(TransformTypeValues::Addke5))
    }
    #[test]
    fn addke6_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_1011, 0b0000_0000];
        assert_eq!(expected, Into::<Vec<u8>>::into(TransformTypeValues::Addke6))
    }
    #[test]
    fn addke7_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_1100, 0b0000_0000];
        assert_eq!(expected, Into::<Vec<u8>>::into(TransformTypeValues::Addke7))
    }
    #[test]
    fn unassigned_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b0000_1101, 0b0000_0000];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::Unassigned)
        )
    }
    #[test]
    fn private_use_can_be_encoded_into_octet() {
        let expected: Vec<u8> = vec![0b1111_1111, 0b0000_0000];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformTypeValues::PrivateUse)
        )
    }

    #[test]
    fn reserved_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0000, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Reserved
        )
    }
    #[test]
    fn encr_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[
            0b0000_0001,
            0b0000_0000,
            0b0000_0000,
            0b0000_0011,
            0b1000_0000,
            0b0000_1110,
            0b0000_0000,
            0b1010_1000,
        ];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Encr(EncryptionAlgorithmTransformId::Encr3Des(168))
        )
    }
    #[test]
    fn prf_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0010, 0b0000_0000, 0b0000_0000, 0b0000_0010];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Prf(PseudoRandomFunctionTransformId::PrfHmacSha1)
        )
    }
    #[test]
    fn integ_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0011, 0b0000_0000, 0b0000_0000, 0b0000_0010];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthHmacSha1_96)
        )
    }
    #[test]
    fn ke_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0100, 0b0000_0000, 0b0000_0000, 0b0000_0010];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Ke(KeyExchangeMethodTransformId::Ke1024BitModpGroup)
        )
    }
    #[test]
    fn esn_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0101, 0b0000_0000, 0b0000_0000, 0b0000_0001];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Esn(ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers)
        )
    }
    #[test]
    fn addke1_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0110, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Addke1
        )
    }
    #[test]
    fn addke2_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_0111, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Addke2
        )
    }
    #[test]
    fn addke3_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_1000, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Addke3
        )
    }
    #[test]
    fn addke4_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_1001, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Addke4
        )
    }
    #[test]
    fn addke5_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_1010, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Addke5
        )
    }
    #[test]
    fn addke6_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_1011, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Addke6
        )
    }
    #[test]
    fn addke7_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_1100, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Addke7
        )
    }
    #[test]
    fn unassigned_min_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b0000_1101, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Unassigned
        )
    }
    #[test]
    fn unassigned_max_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b1111_0000, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::Unassigned
        )
    }
    #[test]
    fn private_use_min_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b1111_0001, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::PrivateUse
        )
    }
    #[test]
    fn private_use_max_can_be_decoded_from_octet() {
        const VALUE: &'static [u8] = &[0b1111_1111, 0b0000_0000, 0b0000_0000, 0b0000_0000];
        assert_eq!(
            TransformTypeValues::from(VALUE),
            TransformTypeValues::PrivateUse
        )
    }
    #[test]
    fn integ_calculates_correct_length() {
        let transform = TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthHmacSha1_96);
        let len = Into::<Vec<u8>>::into(transform).len();
        assert_eq!(len, transform.calc_size())
    }
    #[test]
    fn encr_calculates_correct_length() {
        let transform = TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(256));
        let len = Into::<Vec<u8>>::into(transform).len();
        assert_eq!(len, transform.calc_size())
    }
}
