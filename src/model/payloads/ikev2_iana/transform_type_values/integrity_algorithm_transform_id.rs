/// Integrity Algorithm Transform ID
///
/// For Transform Type 3 [`super::TransformTypeValues::Integ`], the Transform IDs are defined in
/// this enum. Values are as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityAlgorithmTransformId {
    /// NONE ([RFC7296])
    None,

    // AUTH_HMAC_MD5_96 ([RFC2403][RFC7296]) Deprecated as stated in [RFC8247]
    //AuthHmacMd5_96,
    /// AUTH_HMAC_SHA1_96 ([RFC2404][RFC7296])
    AuthHmacSha1_96,

    // AUTH_DES_MAC ([UNSPECIFIED]) Deprecated as stated in [RFC8247]
    //AuthDesMac,

    // AUTH_KPDK_MD5 ([UNSPECIFIED]) Deprecated as stated in [RFC8247]
    //AuthKpdkMd5,
    /// AUTH_AES_XCBC_96 ([RFC3566][RFC7296])
    AuthAesXcbc96,

    // AUTH_HMAC_MD5_128 ([RFC4595]) Deprecated as stated in [RFC9395]
    //AuthHmacMd5_128,

    // AUTH_HMAC_SHA1_160 ([RFC4595]) Deprecated as stated in [RFC9395]
    //AuthHmacSha1_160,
    /// AUTH_AES_CMAC_96 ([RFC4494])
    AuthAesCmac96,

    /// AUTH_AES_128_GMAC ([RFC4543])
    AuthAes128Gmac,

    /// AUTH_AES_192_GMAC ([RFC4543])
    AuthAes192Gmac,

    /// AUTH_AES_256_GMAC ([RFC4543])
    AuthAes256Gmac,

    /// AUTH_HMAC_SHA2_256_128 ([RFC4868])
    AuthHmacSha2_256_128,

    /// AUTH_HMAC_SHA2_384_192 ([RFC4868])
    AuthHmacSha2_384_192,

    /// AUTH_HMAC_SHA2_512_256 ([RFC4868])
    AuthHmacSha2_512_256,

    /// Unassigned
    Unassigned,

    /// Private use ([RFC7296])
    PrivateUse,
}

impl Into<u16> for IntegrityAlgorithmTransformId {
    fn into(self) -> u16 {
        match self {
            Self::None => 0,
            Self::AuthHmacSha1_96 => 2,
            Self::AuthAesXcbc96 => 5,
            Self::AuthAesCmac96 => 8,
            Self::AuthAes128Gmac => 9,
            Self::AuthAes192Gmac => 10,
            Self::AuthAes256Gmac => 11,
            Self::AuthHmacSha2_256_128 => 12,
            Self::AuthHmacSha2_384_192 => 13,
            Self::AuthHmacSha2_512_256 => 14,
            Self::Unassigned => 15,
            Self::PrivateUse => 1024,
        }
    }
}

impl From<u16> for IntegrityAlgorithmTransformId {
    fn from(value: u16) -> Self {
        match value {
            0 => Self::None,
            2 => Self::AuthHmacSha1_96,
            5 => Self::AuthAesXcbc96,
            8 => Self::AuthAesCmac96,
            9 => Self::AuthAes128Gmac,
            10 => Self::AuthAes192Gmac,
            11 => Self::AuthAes256Gmac,
            12 => Self::AuthHmacSha2_256_128,
            13 => Self::AuthHmacSha2_384_192,
            14 => Self::AuthHmacSha2_512_256,
            1024..=65535 => Self::PrivateUse,
            _ => Self::Unassigned,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn none_can_be_encoded_into_u16() {
        assert_eq!(0, Into::<u16>::into(IntegrityAlgorithmTransformId::None))
    }
    #[test]
    fn authhmacsha1_96_can_be_encoded_into_u16() {
        assert_eq!(
            2,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthHmacSha1_96)
        )
    }
    #[test]
    fn authaesxcbc96_can_be_encoded_into_u16() {
        assert_eq!(
            5,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthAesXcbc96)
        )
    }
    #[test]
    fn authaescmac96_can_be_encoded_into_u16() {
        assert_eq!(
            8,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthAesCmac96)
        )
    }
    #[test]
    fn authaes128gmac_can_be_encoded_into_u16() {
        assert_eq!(
            9,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthAes128Gmac)
        )
    }
    #[test]
    fn authaes192gmac_can_be_encoded_into_u16() {
        assert_eq!(
            10,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthAes192Gmac)
        )
    }
    #[test]
    fn authaes256gmac_can_be_encoded_into_u16() {
        assert_eq!(
            11,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthAes256Gmac)
        )
    }
    #[test]
    fn authhmacsha2_256_128_can_be_encoded_into_u16() {
        assert_eq!(
            12,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthHmacSha2_256_128)
        )
    }
    #[test]
    fn authhmacsha2_384_192_can_be_encoded_into_u16() {
        assert_eq!(
            13,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthHmacSha2_384_192)
        )
    }
    #[test]
    fn authhmacsha2_512_256_can_be_encoded_into_u16() {
        assert_eq!(
            14,
            Into::<u16>::into(IntegrityAlgorithmTransformId::AuthHmacSha2_512_256)
        )
    }
    #[test]
    fn unassigned_can_be_encoded_into_u16() {
        assert_eq!(
            15,
            Into::<u16>::into(IntegrityAlgorithmTransformId::Unassigned)
        )
    }
    #[test]
    fn privateuse_can_be_encoded_into_u16() {
        assert_eq!(
            1024,
            Into::<u16>::into(IntegrityAlgorithmTransformId::PrivateUse)
        )
    }
    #[test]
    fn none_can_be_decoded_from_u16() {
        assert_eq!(0, Into::<u16>::into(IntegrityAlgorithmTransformId::None))
    }
    #[test]
    fn authhmacsha1_96_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(2),
            IntegrityAlgorithmTransformId::AuthHmacSha1_96
        )
    }
    #[test]
    fn authaesxcbc96_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(5),
            IntegrityAlgorithmTransformId::AuthAesXcbc96
        )
    }
    #[test]
    fn authaescmac96_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(8),
            IntegrityAlgorithmTransformId::AuthAesCmac96
        )
    }
    #[test]
    fn authaes128gmac_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(9),
            IntegrityAlgorithmTransformId::AuthAes128Gmac
        )
    }
    #[test]
    fn authaes192gmac_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(10),
            IntegrityAlgorithmTransformId::AuthAes192Gmac
        )
    }
    #[test]
    fn authaes256gmac_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(11),
            IntegrityAlgorithmTransformId::AuthAes256Gmac
        )
    }
    #[test]
    fn authhmacsha2_256_128_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(12),
            IntegrityAlgorithmTransformId::AuthHmacSha2_256_128
        )
    }
    #[test]
    fn authhmacsha2_384_192_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(13),
            IntegrityAlgorithmTransformId::AuthHmacSha2_384_192
        )
    }
    #[test]
    fn authhmacsha2_512_256_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(14),
            IntegrityAlgorithmTransformId::AuthHmacSha2_512_256
        )
    }
    #[test]
    fn unassigned_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(15),
            IntegrityAlgorithmTransformId::Unassigned
        )
    }
    #[test]
    fn privateuse_min_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(1024),
            IntegrityAlgorithmTransformId::PrivateUse
        )
    }
    #[test]
    fn privateuse_max_can_be_decoded_from_u16() {
        assert_eq!(
            IntegrityAlgorithmTransformId::from(65535),
            IntegrityAlgorithmTransformId::PrivateUse
        )
    }
}
