use super::EncryptionAlgorithmTransformId;

/// Transform Attributes as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
///
/// Each transform in a Security Association payload may include attributes that modify or complete
/// the specification of the transform. The set of valid attributes depends on the transform.
/// Currently, only a single attribute type is defined: the Key Length attribute is used by certain
/// encryption transforms with variable-length keys (see below for details).
///
/// The attributes are type/value pairs and are defined below. Attributes can have a value with a
/// fixed two-octet length or a variable-length value. For the latter, the attribute is encoded as
/// type/length/value.
///
/// ```text
///                     1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |A|       Attribute Type        |    AF=0  Attribute Length     |
/// |F|                             |    AF=1  Attribute Value      |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                   AF=0  Attribute Value                       |
/// |                   AF=1  Not Transmitted                       |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// * Attribute Format (AF) (1 bit) - Indicates whether the data attribute follows the
///   Type/Length/Value (TLV) format or a shortened Type/Value (TV) format. If the AF bit is zero
///   (0), then the attribute uses TLV format; if the AF bit is one (1), the TV format (with
///   two-byte value) is used.
///
/// * Attribute Type (15 bits) - Unique identifier for each type of attribute (see below).
///
/// * Attribute Value (variable length) - Value of the attribute associated with the attribute type.
///   If the AF bit is a zero (0), this field has a variable length defined by the Attribute Length
///   field.  If the AF bit is a one (1), the Attribute Value has a length of 2 octets.
///
/// The only currently defined attribute type (Key Length) is fixed length; the variable-length
/// encoding specification is included only for future extensions. Attributes described as fixed
/// length MUST NOT be encoded using the variable-length encoding unless that length exceeds two
/// bytes. Variable-length attributes MUST NOT be encoded as fixed-length even if their value can
/// fit into two octets. Note: This is a change from IKEv1, where increased flexibility may have
/// simplified the composer of messages but certainly complicated the parser.
///
/// The values in the following table are only current as of the publication date of RFC 4306. Other
/// values may have been added since then or will be added after the publication of this document.
/// Readers should refer to [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml#ikev2-parameters-4) for the latest values.
///
/// | Value       | Attribute Type       | Format | Reference |
/// | ----------- | -------------------- | ------ | --------- |
/// | 0-13        | Reserved             |        | [RFC7296] |
/// | 14          | Key Length (in bits) | TV     | [RFC7296] |
/// | 15-17       | Reserved             |        | [RFC7296] |
/// | 18-16383    | Unassigned           |        |           |
/// | 16384-32767 | Private use          |        | [RFC7296] |
///
/// Values 0-13 and 15-17 were used in a similar context in IKEv1, and should not be assigned except
/// to matching values. The Key Length attribute specifies the key length in bits (MUST use network
/// byte order) for certain transforms as follows:
///
/// * The Key Length attribute MUST NOT be used with transforms that use a fixed-length key. For
///   example, this includes ENCR_DES, ENCR_IDEA, and all the Type 2 (Pseudorandom Function) and
///   Type 3 (Integrity Algorithm) transforms specified in this document. It is recommended that
///   future Type 2 or 3 transforms do not use this attribute.
///
/// * Some transforms specify that the Key Length attribute MUST be always included (omitting the
///   attribute is not allowed, and proposals not containing it MUST be rejected). For example, this
///   includes ENCR_AES_CBC and ENCR_AES_CTR.
///
/// * Some transforms allow variable-length keys, but also specify a default key length if the
///   attribute is not included. For example, these transforms include ENCR_RC5 and ENCR_BLOWFISH.
///
/// Implementation note: To further interoperability and to support upgrading endpoints
/// independently, implementers of this protocol SHOULD accept values that they deem to supply
/// greater security. For instance, if a peer is configured to accept a variable-length cipher with
/// a key length of X bits and is offered that cipher with a larger key length, the implementation
/// SHOULD accept the offer if it supports use of the longer key.
///
/// Support for this capability allows a responder to express a concept of "at least" a certain
/// level of security -- "a key length of _at least_ X bits for cipher Y". However, as the attribute
/// is always returned unchanged (see the next section), an initiator willing to accept multiple key
/// lengths has to include multiple transforms with the same Transform Type, each with a different
/// Key Length attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(unused)]
pub enum TransformAttributeType {
    r#None,
    Reserved,
    KeyLength(u16),
    Unassigned,
    PrivateUse,
}

impl TransformAttributeType {
    /// Calculates size in bytes.
    pub fn calc_size(&self) -> usize {
        match self {
            Self::KeyLength(_) => 4,
            _ => 0,
        }
    }
}

impl From<EncryptionAlgorithmTransformId> for TransformAttributeType {
    fn from(value: EncryptionAlgorithmTransformId) -> Self {
        match value {
            EncryptionAlgorithmTransformId::Encr3Des(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesCbc(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesCtr(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesCcm8(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesCcm12(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesCcm16(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesGcm8(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesGcm12(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesGcm16(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrNullAuthAesGmac(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrCamelliaCbc(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrCamelliaCtr(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrCamelliaCcm8(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrCamelliaCcm12(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrCamelliaCcm16(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesCcm8Iiv(length) => Self::KeyLength(length),
            EncryptionAlgorithmTransformId::EncrAesGcm16Iiv(length) => Self::KeyLength(length),
            _ => Self::None,
        }
    }
}

impl Into<Vec<u8>> for TransformAttributeType {
    fn into(self) -> Vec<u8> {
        let mut ret_val: Vec<u8> = vec![];
        if let Self::KeyLength(length) = self {
            ret_val.push(0b1000_0000);
            ret_val.push(0b0000_1110);
            ret_val.push((length >> 8) as u8);
            ret_val.push((length >> 0) as u8);
        }
        ret_val
    }
}

impl From<&[u8]> for TransformAttributeType {
    fn from(value: &[u8]) -> Self {
        let _attribute_format = (value[0] & 0b1000_0000) == 0b1000_0000;
        let attribute_type = (((value[0] & 0b0111_1111) as u16) << 8) | value[1] as u16;
        match attribute_type {
            14 => {
                let length = ((value[2] as u16) << 8) | value[3] as u16;
                Self::KeyLength(length)
            }
            _ => Self::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_returns_empty_structure() {
        let expected: Vec<u8> = vec![];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformAttributeType::None)
        )
    }
    #[test]
    fn reserved_returns_empty_structure() {
        let expected: Vec<u8> = vec![];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformAttributeType::Reserved)
        )
    }
    #[test]
    fn key_length_168_can_be_encoded_into_valid_vec() {
        let expected: Vec<u8> = vec![128, 14, 0, 168];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformAttributeType::KeyLength(168))
        )
    }
    #[test]
    fn key_length_256_can_be_encoded_into_valid_vec() {
        let expected: Vec<u8> = vec![128, 14, 1, 0];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformAttributeType::KeyLength(256))
        )
    }
    #[test]
    fn key_length_168_can_be_decoded_from_valid_vec() {
        const VALUE: &'static [u8] = &[128, 14, 0, 168];
        assert_eq!(
            TransformAttributeType::from(VALUE),
            TransformAttributeType::KeyLength(168)
        )
    }
    #[test]
    fn key_length_256_can_be_decoded_from_valid_vec() {
        const VALUE: &'static [u8] = &[128, 14, 1, 0];
        assert_eq!(
            TransformAttributeType::from(VALUE),
            TransformAttributeType::KeyLength(256)
        )
    }
    #[test]
    fn unassigned_returns_empty_structure() {
        let expected: Vec<u8> = vec![];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformAttributeType::Unassigned)
        )
    }
    #[test]
    fn private_use_returns_empty_structure() {
        let expected: Vec<u8> = vec![];
        assert_eq!(
            expected,
            Into::<Vec<u8>>::into(TransformAttributeType::PrivateUse)
        )
    }
    #[test]
    fn encr3des_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(168);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::Encr3Des(168))
        )
    }
    #[test]
    fn encraescbc_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesCbc(128))
        )
    }
    #[test]
    fn encraesctr_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesCtr(128))
        )
    }
    #[test]
    fn encraesccm8_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesCcm8(128))
        )
    }
    #[test]
    fn encraesccm12_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesCcm12(128))
        )
    }
    #[test]
    fn encraesccm16_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesCcm16(128))
        )
    }
    #[test]
    fn encraesgcm8_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesGcm8(128))
        )
    }
    #[test]
    fn encraesgcm12_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesGcm12(128))
        )
    }
    #[test]
    fn encraesgcm16_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesGcm16(128))
        )
    }
    #[test]
    fn encrnullauthaesgmac_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrNullAuthAesGmac(128))
        )
    }
    #[test]
    fn encraescamelliacbc_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrCamelliaCbc(128))
        )
    }
    #[test]
    fn encraescamelliactr_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrCamelliaCtr(128))
        )
    }
    #[test]
    fn encraescamelliaccm8_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrCamelliaCcm8(128))
        )
    }
    #[test]
    fn encraescamelliaccm12_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrCamelliaCcm12(128))
        )
    }
    #[test]
    fn encraescamelliaccm16_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrCamelliaCcm16(128))
        )
    }
    #[test]
    fn encraesccm8iiv_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesCcm8Iiv(128))
        )
    }
    #[test]
    fn encraesgrm16iiv_can_be_encoded_into_valid_structure() {
        let expected = TransformAttributeType::KeyLength(128);
        assert_eq!(
            expected,
            TransformAttributeType::from(EncryptionAlgorithmTransformId::EncrAesGcm16Iiv(128))
        )
    }
    #[test]
    fn unassigned_calculates_correct_size() {
        let expected = 0;
        assert_eq!(expected, TransformAttributeType::Unassigned.calc_size())
    }
    #[test]
    fn private_use_calculates_correct_size() {
        let expected = 0;
        assert_eq!(expected, TransformAttributeType::PrivateUse.calc_size())
    }
    #[test]
    fn reserved_calculates_correct_size() {
        let expected = 0;
        assert_eq!(expected, TransformAttributeType::Reserved.calc_size())
    }
    #[test]
    fn none_calculates_correct_size() {
        let expected = 0;
        assert_eq!(expected, TransformAttributeType::r#None.calc_size())
    }
    #[test]
    fn keylength_calculates_correct_size() {
        let expected = 4;
        assert_eq!(expected, TransformAttributeType::KeyLength(168).calc_size())
    }
}
