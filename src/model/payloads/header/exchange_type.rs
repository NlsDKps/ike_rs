/// # Exchange Type
///
/// Indicates the type of exchange being used. This constrains the payloads sent in each message in
/// an exchange. The values in this enum table are based on
/// [IKEV2IANA](http://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeType {
    /// 0-33 - Reserved [RFC7296](https://datatracker.ietf.org/doc/rfc7296/)
    Reserved,

    /// 34 - IKE_SA_INIT [RFC7296](https://datatracker.ietf.org/doc/rfc7296/)
    IkeSaInit,

    /// 35 - IKE_AUTH
    /// [RFC7296](https://datatracker.ietf.org/doc/rfc7296/)
    IkeAuth,

    /// 36 - CREATE_CHILD_SA
    /// [RFC7296](https://datatracker.ietf.org/doc/rfc7296/)
    CreateChildSa,

    /// 37 - INFORMATIONAL
    /// [RFC7296](https://datatracker.ietf.org/doc/rfc7296/)
    Informal,

    /// 38 - IKE_SESSION_RESUME
    /// [RFC5723](https://datatracker.ietf.org/doc/rfc5723/)
    IkeSessionResume,

    /// 39 - GSA_AUTH
    /// [draft-yeung-g-ikev2](https://datatracker.ietf.org/doc/draft-yeung-g-ikev2/)
    GsaAuth,

    /// 40 - GSA_REGISTRATION
    /// [draft-yeung-g-ikev2](https://datatracker.ietf.org/doc/draft-yeung-g-ikev2/)
    GsaRegistration,

    /// 41 - GSA_REKEY
    /// [draft-yeung-g-ikev2](https://datatracker.ietf.org/doc/draft-yeung-g-ikev2/)
    GsaRekey,

    /// 43 - IKE_INTERMEDIATE
    /// [RFC9242](https://datatracker.ietf.org/doc/rfc9242/)
    IkeIntermediate,

    /// 44 - IKE_FOLLOWUP_KE
    /// [RFC9370](https://datatracker.ietf.org/doc/rfc9370/)
    IkeFollowupKe,

    /// 42, 45-239 - Unassigned
    Unassigned,

    /// 240-255 - Private use
    /// [RFC7296](https://datatracker.ietf.org/doc/rfc7296/)
    PrivateUse,
}

impl Into<u8> for ExchangeType {
    fn into(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::IkeSaInit => 34,
            Self::IkeAuth => 35,
            Self::CreateChildSa => 36,
            Self::Informal => 37,
            Self::IkeSessionResume => 38,
            Self::GsaAuth => 39,
            Self::GsaRegistration => 40,
            Self::GsaRekey => 41,
            Self::Unassigned => 42,
            Self::IkeIntermediate => 43,
            Self::IkeFollowupKe => 44,
            Self::PrivateUse => 255,
            _ => 1,
        }
    }
}

impl From<u8> for ExchangeType {
    fn from(value: u8) -> Self {
        match value {
            0..=33 => Self::Reserved,
            34 => Self::IkeSaInit,
            35 => Self::IkeAuth,
            36 => Self::CreateChildSa,
            37 => Self::Informal,
            38 => Self::IkeSessionResume,
            39 => Self::GsaAuth,
            40 => Self::GsaRegistration,
            41 => Self::GsaRekey,
            43 => Self::IkeIntermediate,
            44 => Self::IkeFollowupKe,
            240..=255 => Self::PrivateUse,
            _ => Self::Unassigned,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0000_0000, Into::<u8>::into(ExchangeType::Reserved))
    }
    #[test]
    fn ike_sa_init_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_0010, Into::<u8>::into(ExchangeType::IkeSaInit))
    }
    #[test]
    fn ike_auth_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_0011, Into::<u8>::into(ExchangeType::IkeAuth))
    }
    #[test]
    fn create_child_sa_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_0100, Into::<u8>::into(ExchangeType::CreateChildSa))
    }
    #[test]
    fn informal_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_0101, Into::<u8>::into(ExchangeType::Informal))
    }
    #[test]
    fn ike_session_resume_can_be_encoded_into_valid_octet() {
        assert_eq!(
            0b0010_0110,
            Into::<u8>::into(ExchangeType::IkeSessionResume)
        )
    }
    #[test]
    fn gsa_auth_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_0111, Into::<u8>::into(ExchangeType::GsaAuth))
    }
    #[test]
    fn gsa_registration_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_1000, Into::<u8>::into(ExchangeType::GsaRegistration))
    }
    #[test]
    fn gsa_rekey_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_1001, Into::<u8>::into(ExchangeType::GsaRekey))
    }
    #[test]
    fn unassigned_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_1010, Into::<u8>::into(ExchangeType::Unassigned))
    }
    #[test]
    fn ike_intermediate_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_1011, Into::<u8>::into(ExchangeType::IkeIntermediate))
    }
    #[test]
    fn ike_followup_ke_can_be_encoded_into_valid_octet() {
        assert_eq!(0b0010_1100, Into::<u8>::into(ExchangeType::IkeFollowupKe))
    }
    #[test]
    fn private_use_can_be_encoded_into_valid_octet() {
        assert_eq!(0b1111_1111, Into::<u8>::into(ExchangeType::PrivateUse))
    }
    #[test]
    fn reserved_can_be_decoded_from_octet() {
        for i in 0..=33 {
            assert_eq!(ExchangeType::Reserved, ExchangeType::from(i));
        }
    }
    #[test]
    fn ike_sa_init_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::IkeSaInit, ExchangeType::from(34));
    }
    #[test]
    fn ike_auth_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::IkeAuth, ExchangeType::from(35));
    }
    #[test]
    fn create_child_sa_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::CreateChildSa, ExchangeType::from(36));
    }
    #[test]
    fn informal_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::Informal, ExchangeType::from(37));
    }
    #[test]
    fn ike_session_resume_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::IkeSessionResume, ExchangeType::from(38));
    }
    #[test]
    fn gsa_auth_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::GsaAuth, ExchangeType::from(39));
    }
    #[test]
    fn gsa_registration_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::GsaRegistration, ExchangeType::from(40));
    }
    #[test]
    fn gsa_rekey_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::GsaRekey, ExchangeType::from(41));
    }
    #[test]
    fn ike_intermediate_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::IkeIntermediate, ExchangeType::from(43));
    }
    #[test]
    fn ike_followup_ke_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::IkeFollowupKe, ExchangeType::from(44));
    }
    #[test]
    fn private_use_can_be_decoded_from_octet() {
        for i in 240..=255 {
            assert_eq!(ExchangeType::PrivateUse, ExchangeType::from(i));
        }
    }
    #[test]
    fn unassigned_can_be_decoded_from_octet() {
        assert_eq!(ExchangeType::Unassigned, ExchangeType::from(42));
        for i in 45..=239 {
            assert_eq!(ExchangeType::Unassigned, ExchangeType::from(i));
        }
    }
}
