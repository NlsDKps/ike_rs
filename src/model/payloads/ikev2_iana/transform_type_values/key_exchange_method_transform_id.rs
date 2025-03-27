/// Key Exchange Method Transform ID
///
/// For Transform Type 4 [`super::TransformTypeValues::Ke`], the Transform IDs are defined in
/// this enum. Values are as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchangeMethodTransformId {
    /// NONE ([RFC7296])
    None,

    // 768-bit MODP Group ([RFC7296]) Deprecated as stated in [RFC8247]
    //Ke768BitModpGroup,
    /// 1024-bit MODP Group ([RFC7296])
    Ke1024BitModpGroup,

    /// Reserved ([RFC7296])
    Reserved,

    /// 1536-bit MODP Group ([RFC3526])
    Ke1536BitModpGroup,

    /// 2048-bit MODP Group ([RFC3526])
    Ke2048BitModpGroup,

    /// 3072-bit MODP Group ([RFC3526])
    Ke3072BitModpGroup,

    /// 4096-bit MODP Group ([RFC3526])
    Ke4096BitModpGroup,

    /// 6144-bit MODP Group ([RFC3526])
    Ke6144BitModpGroup,

    /// 8192-bit MODP Group ([RFC3526])
    Ke8192BitModpGroup,

    /// 256-bit random ECP group ([RFC5903])
    Ke256BitRandomEcpGroup,

    /// 384-bit random ECP group ([RFC5903])
    Ke384BitRandomEcpGroup,

    /// 521-bit random ECP group ([RFC5903])
    Ke521BitRandomEcpGroup,

    // 1024-bit MODP Group with 160-bit Prime Order Subgroup ([RFC5114]) Deprecated as stated in [RFC8247]
    //Ke1024BitModpGroupWith160BitPrimeOrderSubgroup,
    /// 2048-bit MODP Group with 224-bit Prime Order Subgroup ([RFC5114])
    Ke2048BitModpGroupWith224BitPrimeOrderSubgroup,

    /// 2048-bit MODP Group with 256-bit Prime Order Subgroup ([RFC5114])
    Ke2048BitModpGroupWith256BitPrimeOrderSubgroup,

    /// 192-bit Random ECP Group ([RFC5114])
    Ke192BitRandomEcpGroup,

    /// 224-bit Random ECP Group ([RFC5114])
    Ke224BitRandomEcpGroup,

    /// brainpoolP224r1 ([RFC6954])
    KeBrainpoolP224r1,

    /// brainpoolP256r1 ([RFC6954])
    KeBrainpoolP256r1,

    /// brainpoolP384r1 ([RFC6954])
    KeBrainpoolP384r1,

    /// brainpoolP512r1 ([RFC6954])
    KeBrainpoolP512r1,

    /// Curve25519 ([RFC8031])
    KeCurve25519,

    /// Curve448 ([RFC8031])
    KeCurve448,

    /// GOST3410_2012_256 ([RFC9385])
    KeGost3410_2012_256,

    /// GOST3410_2012_512 ([RFC9385])
    KeGost3410_2012_512,

    /// Unassigned ([RFC7296])
    Unassigned,

    /// Reserved for Private Use ([RFC7296])
    PrivateUse,
}

impl Into<u16> for KeyExchangeMethodTransformId {
    fn into(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Ke1024BitModpGroup => 2,
            Self::Reserved => 3,
            Self::Ke1536BitModpGroup => 5,
            Self::Ke2048BitModpGroup => 14,
            Self::Ke3072BitModpGroup => 15,
            Self::Ke4096BitModpGroup => 16,
            Self::Ke6144BitModpGroup => 17,
            Self::Ke8192BitModpGroup => 18,
            Self::Ke256BitRandomEcpGroup => 19,
            Self::Ke384BitRandomEcpGroup => 20,
            Self::Ke521BitRandomEcpGroup => 21,
            Self::Ke2048BitModpGroupWith224BitPrimeOrderSubgroup => 23,
            Self::Ke2048BitModpGroupWith256BitPrimeOrderSubgroup => 24,
            Self::Ke192BitRandomEcpGroup => 25,
            Self::Ke224BitRandomEcpGroup => 26,
            Self::KeBrainpoolP224r1 => 27,
            Self::KeBrainpoolP256r1 => 28,
            Self::KeBrainpoolP384r1 => 29,
            Self::KeBrainpoolP512r1 => 30,
            Self::KeCurve25519 => 31,
            Self::KeCurve448 => 32,
            Self::KeGost3410_2012_256 => 33,
            Self::KeGost3410_2012_512 => 34,
            Self::Unassigned => 35,
            Self::PrivateUse => 65535,
        }
    }
}

impl From<u16> for KeyExchangeMethodTransformId {
    fn from(value: u16) -> Self {
        match value {
            0 => Self::None,
            2 => Self::Ke1024BitModpGroup,
            3 | 4 => Self::Reserved,
            5 => Self::Ke1536BitModpGroup,
            14 => Self::Ke2048BitModpGroup,
            15 => Self::Ke3072BitModpGroup,
            16 => Self::Ke4096BitModpGroup,
            17 => Self::Ke6144BitModpGroup,
            18 => Self::Ke8192BitModpGroup,
            19 => Self::Ke256BitRandomEcpGroup,
            20 => Self::Ke384BitRandomEcpGroup,
            21 => Self::Ke521BitRandomEcpGroup,
            23 => Self::Ke2048BitModpGroupWith224BitPrimeOrderSubgroup,
            24 => Self::Ke2048BitModpGroupWith256BitPrimeOrderSubgroup,
            25 => Self::Ke192BitRandomEcpGroup,
            26 => Self::Ke224BitRandomEcpGroup,
            27 => Self::KeBrainpoolP224r1,
            28 => Self::KeBrainpoolP256r1,
            29 => Self::KeBrainpoolP384r1,
            30 => Self::KeBrainpoolP512r1,
            31 => Self::KeCurve25519,
            32 => Self::KeCurve448,
            33 => Self::KeGost3410_2012_256,
            34 => Self::KeGost3410_2012_512,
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
        assert_eq!(0, Into::<u16>::into(KeyExchangeMethodTransformId::None))
    }
    #[test]
    fn ke_1024_bit_modp_group_can_be_encoded_into_u16() {
        assert_eq!(
            2,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke1024BitModpGroup)
        )
    }
    #[test]
    fn reserved_can_be_encoded_into_u16() {
        assert_eq!(3, Into::<u16>::into(KeyExchangeMethodTransformId::Reserved))
    }
    #[test]
    fn ke_1536_bit_modp_group_can_be_encoded_into_u16() {
        assert_eq!(
            5,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke1536BitModpGroup)
        )
    }
    #[test]
    fn ke_2048_bit_modp_group_can_be_encoded_into_u16() {
        assert_eq!(
            14,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke2048BitModpGroup)
        )
    }
    #[test]
    fn ke_3072_bit_modp_group_can_be_encoded_into_u16() {
        assert_eq!(
            15,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke3072BitModpGroup)
        )
    }
    #[test]
    fn ke_4096_bit_modp_group_can_be_encoded_into_u16() {
        assert_eq!(
            16,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke4096BitModpGroup)
        )
    }
    #[test]
    fn ke_6144_bit_modp_group_can_be_encoded_into_u16() {
        assert_eq!(
            17,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke6144BitModpGroup)
        )
    }
    #[test]
    fn ke_8192_bit_modp_group_can_be_encoded_into_u16() {
        assert_eq!(
            18,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke8192BitModpGroup)
        )
    }
    #[test]
    fn ke_256_bit_random_ecp_group_can_be_encoded_into_u16() {
        assert_eq!(
            19,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke256BitRandomEcpGroup)
        )
    }
    #[test]
    fn ke_384_bit_random_ecp_group_can_be_encoded_into_u16() {
        assert_eq!(
            20,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke384BitRandomEcpGroup)
        )
    }
    #[test]
    fn ke_521_bit_random_ecp_group_can_be_encoded_into_u16() {
        assert_eq!(
            21,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke521BitRandomEcpGroup)
        )
    }
    #[test]
    fn ke_2048_bit_modp_group_with_224_bit_prime_order_subgroup_can_be_encoded_into_u16() {
        assert_eq!(
            23,
            Into::<u16>::into(
                KeyExchangeMethodTransformId::Ke2048BitModpGroupWith224BitPrimeOrderSubgroup
            )
        )
    }
    #[test]
    fn ke_2048_bit_modp_group_with_256_bit_prime_order_subgroup_can_be_encoded_into_u16() {
        assert_eq!(
            24,
            Into::<u16>::into(
                KeyExchangeMethodTransformId::Ke2048BitModpGroupWith256BitPrimeOrderSubgroup
            )
        )
    }
    #[test]
    fn ke_192_bit_random_ecp_group_can_be_encoded_into_u16() {
        assert_eq!(
            25,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke192BitRandomEcpGroup)
        )
    }
    #[test]
    fn ke_224_bit_random_ecp_group_can_be_encoded_into_u16() {
        assert_eq!(
            26,
            Into::<u16>::into(KeyExchangeMethodTransformId::Ke224BitRandomEcpGroup)
        )
    }
    #[test]
    fn ke_brainpoolp224r1_can_be_encoded_into_u16() {
        assert_eq!(
            27,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeBrainpoolP224r1)
        )
    }
    #[test]
    fn ke_brainpoolp256r1_can_be_encoded_into_u16() {
        assert_eq!(
            28,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeBrainpoolP256r1)
        )
    }
    #[test]
    fn ke_brainpoolp384r1_can_be_encoded_into_u16() {
        assert_eq!(
            29,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeBrainpoolP384r1)
        )
    }
    #[test]
    fn ke_brainpoolp512r1_can_be_encoded_into_u16() {
        assert_eq!(
            30,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeBrainpoolP512r1)
        )
    }
    #[test]
    fn ke_curve25519_can_be_encoded_into_u16() {
        assert_eq!(
            31,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeCurve25519)
        )
    }
    #[test]
    fn ke_curve448_can_be_encoded_into_u16() {
        assert_eq!(
            32,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeCurve448)
        )
    }
    #[test]
    fn ke_gost3410_2012_256_can_be_encoded_into_u16() {
        assert_eq!(
            33,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeGost3410_2012_256)
        )
    }
    #[test]
    fn ke_gost3410_2012_512_can_be_encoded_into_u16() {
        assert_eq!(
            34,
            Into::<u16>::into(KeyExchangeMethodTransformId::KeGost3410_2012_512)
        )
    }
    #[test]
    fn unassigned_can_be_encoded_into_u16() {
        assert_eq!(
            35,
            Into::<u16>::into(KeyExchangeMethodTransformId::Unassigned)
        )
    }
    #[test]
    fn privateuse_can_be_encoded_into_u16() {
        assert_eq!(
            65535,
            Into::<u16>::into(KeyExchangeMethodTransformId::PrivateUse)
        )
    }

    #[test]
    fn none_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(0),
            KeyExchangeMethodTransformId::None
        )
    }
    #[test]
    fn ke_1024_bit_modp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(2),
            KeyExchangeMethodTransformId::Ke1024BitModpGroup
        )
    }
    #[test]
    fn reserved_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(3),
            KeyExchangeMethodTransformId::Reserved
        )
    }
    #[test]
    fn ke_1536_bit_modp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(5),
            KeyExchangeMethodTransformId::Ke1536BitModpGroup
        )
    }
    #[test]
    fn ke_2048_bit_modp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(14),
            KeyExchangeMethodTransformId::Ke2048BitModpGroup
        )
    }
    #[test]
    fn ke_3072_bit_modp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(15),
            KeyExchangeMethodTransformId::Ke3072BitModpGroup
        )
    }
    #[test]
    fn ke_4096_bit_modp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(16),
            KeyExchangeMethodTransformId::Ke4096BitModpGroup
        )
    }
    #[test]
    fn ke_6144_bit_modp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(17),
            KeyExchangeMethodTransformId::Ke6144BitModpGroup
        )
    }
    #[test]
    fn ke_8192_bit_modp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(18),
            KeyExchangeMethodTransformId::Ke8192BitModpGroup
        )
    }
    #[test]
    fn ke_256_bit_random_ecp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(19),
            KeyExchangeMethodTransformId::Ke256BitRandomEcpGroup
        )
    }
    #[test]
    fn ke_384_bit_random_ecp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(20),
            KeyExchangeMethodTransformId::Ke384BitRandomEcpGroup
        )
    }
    #[test]
    fn ke_521_bit_random_ecp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(21),
            KeyExchangeMethodTransformId::Ke521BitRandomEcpGroup
        )
    }
    #[test]
    fn ke_2048_bit_modp_group_with_224_bit_prime_order_subgroup_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(23),
            KeyExchangeMethodTransformId::Ke2048BitModpGroupWith224BitPrimeOrderSubgroup
        )
    }
    #[test]
    fn ke_2048_bit_modp_group_with_256_bit_prime_order_subgroup_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(24),
            KeyExchangeMethodTransformId::Ke2048BitModpGroupWith256BitPrimeOrderSubgroup
        )
    }
    #[test]
    fn ke_192_bit_random_ecp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(25),
            KeyExchangeMethodTransformId::Ke192BitRandomEcpGroup
        )
    }
    #[test]
    fn ke_224_bit_random_ecp_group_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(26),
            KeyExchangeMethodTransformId::Ke224BitRandomEcpGroup
        )
    }
    #[test]
    fn ke_brainpoolp224r1_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(27),
            KeyExchangeMethodTransformId::KeBrainpoolP224r1
        )
    }
    #[test]
    fn ke_brainpoolp256r1_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(28),
            KeyExchangeMethodTransformId::KeBrainpoolP256r1
        )
    }
    #[test]
    fn ke_brainpoolp384r1_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(29),
            KeyExchangeMethodTransformId::KeBrainpoolP384r1
        )
    }
    #[test]
    fn ke_brainpoolp512r1_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(30),
            KeyExchangeMethodTransformId::KeBrainpoolP512r1
        )
    }
    #[test]
    fn ke_curve25519_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(31),
            KeyExchangeMethodTransformId::KeCurve25519
        )
    }
    #[test]
    fn ke_curve448_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(32),
            KeyExchangeMethodTransformId::KeCurve448
        )
    }
    #[test]
    fn ke_gost3410_2012_256_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(33),
            KeyExchangeMethodTransformId::KeGost3410_2012_256
        )
    }
    #[test]
    fn ke_gost3410_2012_512_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(34),
            KeyExchangeMethodTransformId::KeGost3410_2012_512
        )
    }
    #[test]
    fn unassigned_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(35),
            KeyExchangeMethodTransformId::Unassigned
        )
    }
    #[test]
    fn privateuse_min_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(1024),
            KeyExchangeMethodTransformId::PrivateUse
        )
    }
    #[test]
    fn privateuse_max_can_be_decoded_from_u16() {
        assert_eq!(
            KeyExchangeMethodTransformId::from(65535),
            KeyExchangeMethodTransformId::PrivateUse
        )
    }
}
