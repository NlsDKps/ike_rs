/// Pseudorandom Function Transform ID
///
/// For Transform Type 2 [`super::TransformTypeValues::Prf`], the Transform IDs are defined in
/// this enum. Values are as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PseudoRandomFunctionTransformId {
    /// Reserved ([RFC7296])
    Reserved,

    // PRF_HMAC_MD5 ([RFC2104]) Deprecated as stated in [RFC8247]
    //PrfHmacMd5,
    /// PRF_HMAC_SHA1 ([RFC2104])
    PrfHmacSha1,

    // PRF_HMAC_TIGER ([UNSPECIFIED]) Deprecated as stated in [9395]
    //PrfHmacTiger,
    /// PRF_AES128_XCBC ([RFC4434])
    PrfAes128Xcbc,

    /// PRF_HMAC_SHA2_256 ([RFC4868])
    PrfHmacSha2_256,

    /// PRF_HMAC_SHA2_384 ([RFC4868])
    PrfHmacSha2_384,

    /// PRF_HMAC_SHA2_512 ([RFC4868])
    PrfHmacSha2_512,

    /// PRF_AES128_CMAC ([RFC4615])
    PrfAes128Cmac,

    /// PRF_HMAC_STREEBOG_512([RFC9385])
    PrfHmacStreebog512,

    /// Unassigned
    Unassigned,

    /// Private use ([RFC7296])
    PrivateUse,
}

impl Into<u16> for PseudoRandomFunctionTransformId {
    fn into(self) -> u16 {
        match self {
            Self::Reserved => 0,
            Self::PrfHmacSha1 => 2,
            Self::PrfAes128Xcbc => 4,
            Self::PrfHmacSha2_256 => 5,
            Self::PrfHmacSha2_384 => 6,
            Self::PrfHmacSha2_512 => 7,
            Self::PrfAes128Cmac => 8,
            Self::PrfHmacStreebog512 => 9,
            Self::Unassigned => 10,
            Self::PrivateUse => 1024,
        }
    }
}

impl From<u16> for PseudoRandomFunctionTransformId {
    fn from(value: u16) -> Self {
        match value {
            0 => Self::Reserved,
            2 => Self::PrfHmacSha1,
            4 => Self::PrfAes128Xcbc,
            5 => Self::PrfHmacSha2_256,
            6 => Self::PrfHmacSha2_384,
            7 => Self::PrfHmacSha2_512,
            8 => Self::PrfAes128Cmac,
            9 => Self::PrfHmacStreebog512,
            1024..=65535 => Self::PrivateUse,
            _ => Self::Unassigned,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_can_be_encoded_into_u16() {
        assert_eq!(
            0,
            Into::<u16>::into(PseudoRandomFunctionTransformId::Reserved)
        )
    }
    #[test]
    fn prf_hmac_sha1_can_be_encoded_into_u16() {
        assert_eq!(
            2,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrfHmacSha1)
        )
    }
    #[test]
    fn prf_aes128_xcbc_can_be_encoded_into_u16() {
        assert_eq!(
            4,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrfAes128Xcbc)
        )
    }
    #[test]
    fn prf_hmac_sha2_256_can_be_encoded_into_u16() {
        assert_eq!(
            5,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrfHmacSha2_256)
        )
    }
    #[test]
    fn prf_hmac_sha2_384_can_be_encoded_into_u16() {
        assert_eq!(
            6,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrfHmacSha2_384)
        )
    }
    #[test]
    fn prf_hmac_sha2_512_can_be_encoded_into_u16() {
        assert_eq!(
            7,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrfHmacSha2_512)
        )
    }
    #[test]
    fn prf_aes128_cmac_can_be_encoded_into_u16() {
        assert_eq!(
            8,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrfAes128Cmac)
        )
    }
    #[test]
    fn prf_hmac_streebog512_can_be_encoded_into_u16() {
        assert_eq!(
            9,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrfHmacStreebog512)
        )
    }
    #[test]
    fn private_use_can_be_encoded_into_u16() {
        assert_eq!(
            1024,
            Into::<u16>::into(PseudoRandomFunctionTransformId::PrivateUse)
        )
    }
    #[test]
    fn unassigned_can_be_encoded_into_u16() {
        assert_eq!(
            10,
            Into::<u16>::into(PseudoRandomFunctionTransformId::Unassigned)
        )
    }

    #[test]
    fn reserved_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(0),
            PseudoRandomFunctionTransformId::Reserved
        )
    }
    #[test]
    fn prf_hmac_sha1_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(2),
            PseudoRandomFunctionTransformId::PrfHmacSha1
        )
    }
    #[test]
    fn prf_aes128_xcbc_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(4),
            PseudoRandomFunctionTransformId::PrfAes128Xcbc
        )
    }
    #[test]
    fn prf_hmac_sha2_256_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(5),
            PseudoRandomFunctionTransformId::PrfHmacSha2_256
        )
    }
    #[test]
    fn prf_hmac_sha2_384_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(6),
            PseudoRandomFunctionTransformId::PrfHmacSha2_384
        )
    }
    #[test]
    fn prf_hmac_sha2_512_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(7),
            PseudoRandomFunctionTransformId::PrfHmacSha2_512
        )
    }
    #[test]
    fn prf_aes128_cmac_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(8),
            PseudoRandomFunctionTransformId::PrfAes128Cmac
        )
    }
    #[test]
    fn prf_hmac_streebog512_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(9),
            PseudoRandomFunctionTransformId::PrfHmacStreebog512
        )
    }
    #[test]
    fn private_use_min_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(1024),
            PseudoRandomFunctionTransformId::PrivateUse
        )
    }
    #[test]
    fn private_use_max_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(65535),
            PseudoRandomFunctionTransformId::PrivateUse
        )
    }
    #[test]
    fn unassigned_min_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(10),
            PseudoRandomFunctionTransformId::Unassigned
        )
    }
    #[test]
    fn unassigned_max_can_be_decoded_from_u16() {
        assert_eq!(
            PseudoRandomFunctionTransformId::from(1023),
            PseudoRandomFunctionTransformId::Unassigned
        )
    }
}
