/// IKEv2 Security Protocol Identifier as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IkeV2SecurityProtocolIdentifier {
    Reserved,
    Ike,
    Ah,
    Esp,
    FcEspHeader,
    FcCtAuthentication,
    Unassigned,
    PrivateUse,
}

impl Into<u8> for IkeV2SecurityProtocolIdentifier {
    fn into(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::Ike => 1,
            Self::Ah => 2,
            Self::Esp => 3,
            Self::FcEspHeader => 4,
            Self::FcCtAuthentication => 5,
            Self::Unassigned => 6,
            Self::PrivateUse => 255,
        }
    }
}

impl From<u8> for IkeV2SecurityProtocolIdentifier {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Reserved,
            1 => Self::Ike,
            2 => Self::Ah,
            3 => Self::Esp,
            4 => Self::FcEspHeader,
            5 => Self::FcCtAuthentication,
            6..=200 => Self::Unassigned,
            201..=255 => Self::PrivateUse,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_can_be_encoded_into_valid_octet() {
        assert_eq!(
            0,
            Into::<u8>::into(IkeV2SecurityProtocolIdentifier::Reserved)
        )
    }
    #[test]
    fn ike_can_be_encoded_into_valid_octet() {
        assert_eq!(1, Into::<u8>::into(IkeV2SecurityProtocolIdentifier::Ike))
    }
    #[test]
    fn ah_can_be_encoded_into_valid_octet() {
        assert_eq!(2, Into::<u8>::into(IkeV2SecurityProtocolIdentifier::Ah))
    }
    #[test]
    fn esp_can_be_encoded_into_valid_octet() {
        assert_eq!(3, Into::<u8>::into(IkeV2SecurityProtocolIdentifier::Esp))
    }
    #[test]
    fn fc_esp_header_can_be_encoded_into_valid_octet() {
        assert_eq!(
            4,
            Into::<u8>::into(IkeV2SecurityProtocolIdentifier::FcEspHeader)
        )
    }
    #[test]
    fn fc_ct_authentication_can_be_encoded_into_valid_octet() {
        assert_eq!(
            5,
            Into::<u8>::into(IkeV2SecurityProtocolIdentifier::FcCtAuthentication)
        )
    }

    #[test]
    fn reserved_can_be_decoded_from_valid_octet() {
        assert_eq!(
            IkeV2SecurityProtocolIdentifier::from(0),
            IkeV2SecurityProtocolIdentifier::Reserved
        )
    }
    #[test]
    fn ike_can_be_decoded_from_valid_octet() {
        assert_eq!(
            IkeV2SecurityProtocolIdentifier::from(1),
            IkeV2SecurityProtocolIdentifier::Ike
        )
    }
    #[test]
    fn ah_can_be_decoded_from_valid_octet() {
        assert_eq!(
            IkeV2SecurityProtocolIdentifier::from(2),
            IkeV2SecurityProtocolIdentifier::Ah
        )
    }
    #[test]
    fn esp_can_be_decoded_from_valid_octet() {
        assert_eq!(
            IkeV2SecurityProtocolIdentifier::from(3),
            IkeV2SecurityProtocolIdentifier::Esp
        )
    }
    #[test]
    fn fc_esp_header_can_be_decoded_from_valid_octet() {
        assert_eq!(
            IkeV2SecurityProtocolIdentifier::from(4),
            IkeV2SecurityProtocolIdentifier::FcEspHeader
        )
    }
    #[test]
    fn fc_ct_authentication_can_be_decoded_from_valid_octet() {
        assert_eq!(
            IkeV2SecurityProtocolIdentifier::from(5),
            IkeV2SecurityProtocolIdentifier::FcCtAuthentication
        )
    }
}
