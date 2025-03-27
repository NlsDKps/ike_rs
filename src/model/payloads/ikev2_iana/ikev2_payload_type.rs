/// IKEv2 Payload Type
///
/// Identifier for the payload type of the next payload in the message. If the current payload is
/// the last in the message, then this field will be 0. This field provides a "chaining" capability
/// whereby additional payloads can be added to a message by appending each one to the end of the
/// message and setting the Next Payload field of the preceding payload to indicate the new
/// payload's type. An Encrypted payload, which must always be the last payload of a message, is an
/// exception. It contains data structures in the format of additional payloads. In the header of an
/// Encrypted payload, the Next Payload field is set to the payload type of the first contained
/// payload (instead of 0); conversely, the Next Payload field of the last contained payload is set
/// to zero. The payload type values are listed here.
///
/// The values for this enum are current as of the publication of
/// [IKEV2IANA](http://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IkeV2PayloadType {
    /// No Next Payload
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    NoNextPayload,

    /// Reserved
    ///
    /// > **Note:** Payload type values 1-32 should not be assigned in the future so that there is
    /// > no overlap with the code assignments for IKEv1.
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    Reserved,

    /// SA - Security Association
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    SecurityAssociation,

    /// KE - Key Exchange
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    KeyExchange,

    /// IDi - Identification - Initiator
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    IdentificationInitiator,

    /// IDr - Identification - Responder
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    IdentificationResponder,

    /// CERT - Certificate
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    Certificate,

    /// CERTREQ - Certificate Request
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    CertificateRequest,

    /// AUTH - Authentication
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    Authentication,

    /// Ni, Nr - Nonce
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    Nonce,

    /// N - Notify
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    Notify,

    /// D - Delete
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    Delete,

    /// V - Vendor ID
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    VendorId,

    /// TSi - Traffic Selector - Initiator
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    TrafficSelectorInitiator,

    /// TSr - Traffic Selector - Responder
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    TrafficSelectorResponder,

    /// SK - Encrypted and Authenticated
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    EncryptedAndAuthenticated,

    /// CP - Configuration
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    Configuration,

    /// EAP - Extensible Authentication
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    ExtensibleAuthentication,

    /// GSPM - Generic Secure Password Method
    ///
    /// [RFC6467](https://www.iana.org/go/rfc6467)
    GenericSecurePasswordMethod,

    /// IDg - Group Identification
    ///
    /// [draft-yeung-g-ikev2](https://www.iana.org/go/draft-yeung-g-ikev2)
    GroupIdentification,

    /// GSA - Group Security Association
    ///
    /// [draft-yeung-g-ikev2](https://www.iana.org/go/draft-yeung-g-ikev2)
    GroupSecurityAssociation,

    /// Key Download
    ///
    /// [draft-yeung-g-ikev2](https://www.iana.org/go/draft-yeung-g-ikev2)
    KeyDownload,

    /// SKF - Encrypted and Authenticated Fragment
    ///
    /// [RFC7383](https://www.iana.org/go/rfc7383)
    EncryptedAndAuthenticatedFragment,

    /// PS - Puzzle Solution
    ///
    /// [RFC8019](https://www.iana.org/go/rfc8019)
    PuzzleSolution,

    /// Unassigned
    Unassigned,

    /// Private use
    ///
    /// [RFC7296](https://www.iana.org/go/rfc7296)
    PrivateUse,
}

impl Into<u8> for IkeV2PayloadType {
    fn into(self) -> u8 {
        match self {
            Self::NoNextPayload => 0,
            Self::Reserved => 1,
            Self::SecurityAssociation => 33,
            Self::KeyExchange => 34,
            Self::IdentificationInitiator => 35,
            Self::IdentificationResponder => 36,
            Self::Certificate => 37,
            Self::CertificateRequest => 38,
            Self::Authentication => 39,
            Self::Nonce => 40,
            Self::Notify => 41,
            Self::Delete => 42,
            Self::VendorId => 43,
            Self::TrafficSelectorInitiator => 44,
            Self::TrafficSelectorResponder => 45,
            Self::EncryptedAndAuthenticated => 46,
            Self::Configuration => 47,
            Self::ExtensibleAuthentication => 48,
            Self::GenericSecurePasswordMethod => 49,
            Self::GroupIdentification => 50,
            Self::GroupSecurityAssociation => 51,
            Self::KeyDownload => 52,
            Self::EncryptedAndAuthenticatedFragment => 53,
            Self::PuzzleSolution => 54,
            Self::Unassigned => 55,
            Self::PrivateUse => 128,
        }
    }
}

impl From<u8> for IkeV2PayloadType {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::NoNextPayload,
            1..=32 => Self::Reserved,
            33 => Self::SecurityAssociation,
            34 => Self::KeyExchange,
            35 => Self::IdentificationInitiator,
            36 => Self::IdentificationResponder,
            37 => Self::Certificate,
            38 => Self::CertificateRequest,
            39 => Self::Authentication,
            40 => Self::Nonce,
            41 => Self::Notify,
            42 => Self::Delete,
            43 => Self::VendorId,
            44 => Self::TrafficSelectorInitiator,
            45 => Self::TrafficSelectorResponder,
            46 => Self::EncryptedAndAuthenticated,
            47 => Self::Configuration,
            48 => Self::ExtensibleAuthentication,
            49 => Self::GenericSecurePasswordMethod,
            50 => Self::GroupIdentification,
            51 => Self::GroupSecurityAssociation,
            52 => Self::KeyDownload,
            53 => Self::EncryptedAndAuthenticatedFragment,
            54 => Self::PuzzleSolution,
            128..=255 => Self::PrivateUse,
            _ => Self::Unassigned,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_next_payload_can_be_encoded_into_valid_octet() {
        assert_eq!(0, Into::<u8>::into(IkeV2PayloadType::NoNextPayload))
    }
    #[test]
    fn reserved_can_be_encoded_into_valid_octet() {
        assert_eq!(1, Into::<u8>::into(IkeV2PayloadType::Reserved))
    }
    #[test]
    fn security_association_can_be_encoded_into_valid_octet() {
        assert_eq!(33, Into::<u8>::into(IkeV2PayloadType::SecurityAssociation))
    }
    #[test]
    fn key_exchange_can_be_encoded_into_valid_octet() {
        assert_eq!(34, Into::<u8>::into(IkeV2PayloadType::KeyExchange))
    }
    #[test]
    fn identification_initiator_can_be_encoded_into_valid_octet() {
        assert_eq!(
            35,
            Into::<u8>::into(IkeV2PayloadType::IdentificationInitiator)
        )
    }
    #[test]
    fn identification_responder_can_be_encoded_into_valid_octet() {
        assert_eq!(
            36,
            Into::<u8>::into(IkeV2PayloadType::IdentificationResponder)
        )
    }
    #[test]
    fn certificate_can_be_encoded_into_valid_octet() {
        assert_eq!(37, Into::<u8>::into(IkeV2PayloadType::Certificate))
    }
    #[test]
    fn certificate_request_can_be_encoded_into_valid_octet() {
        assert_eq!(38, Into::<u8>::into(IkeV2PayloadType::CertificateRequest))
    }
    #[test]
    fn authentication_can_be_encoded_into_valid_octet() {
        assert_eq!(39, Into::<u8>::into(IkeV2PayloadType::Authentication))
    }
    #[test]
    fn nonce_can_be_encoded_into_valid_octet() {
        assert_eq!(40, Into::<u8>::into(IkeV2PayloadType::Nonce))
    }
    #[test]
    fn notify_can_be_encoded_into_valid_octet() {
        assert_eq!(41, Into::<u8>::into(IkeV2PayloadType::Notify))
    }
    #[test]
    fn delete_can_be_encoded_into_valid_octet() {
        assert_eq!(42, Into::<u8>::into(IkeV2PayloadType::Delete))
    }
    #[test]
    fn vendor_id_can_be_encoded_into_valid_octet() {
        assert_eq!(43, Into::<u8>::into(IkeV2PayloadType::VendorId))
    }
    #[test]
    fn traffic_selector_initiator_can_be_encoded_into_valid_octet() {
        assert_eq!(
            44,
            Into::<u8>::into(IkeV2PayloadType::TrafficSelectorInitiator)
        )
    }
    #[test]
    fn traffic_selector_responder_can_be_encoded_into_valid_octet() {
        assert_eq!(
            45,
            Into::<u8>::into(IkeV2PayloadType::TrafficSelectorResponder)
        )
    }
    #[test]
    fn encrypted_and_authenticated_can_be_encoded_into_valid_octet() {
        assert_eq!(
            46,
            Into::<u8>::into(IkeV2PayloadType::EncryptedAndAuthenticated)
        )
    }
    #[test]
    fn configuration_can_be_encoded_into_valid_octet() {
        assert_eq!(47, Into::<u8>::into(IkeV2PayloadType::Configuration))
    }
    #[test]
    fn extensible_authentication_can_be_encoded_into_valid_octet() {
        assert_eq!(
            48,
            Into::<u8>::into(IkeV2PayloadType::ExtensibleAuthentication)
        )
    }
    #[test]
    fn generic_secure_password_method_can_be_encoded_into_valid_octet() {
        assert_eq!(
            49,
            Into::<u8>::into(IkeV2PayloadType::GenericSecurePasswordMethod)
        )
    }
    #[test]
    fn group_identification_can_be_encoded_into_valid_octet() {
        assert_eq!(50, Into::<u8>::into(IkeV2PayloadType::GroupIdentification))
    }
    #[test]
    fn group_security_association_can_be_encoded_into_valid_octet() {
        assert_eq!(
            51,
            Into::<u8>::into(IkeV2PayloadType::GroupSecurityAssociation)
        )
    }
    #[test]
    fn key_download_can_be_encoded_into_valid_octet() {
        assert_eq!(52, Into::<u8>::into(IkeV2PayloadType::KeyDownload))
    }
    #[test]
    fn encrypted_and_authenticated_fragment_can_be_encoded_into_valid_octet() {
        assert_eq!(
            53,
            Into::<u8>::into(IkeV2PayloadType::EncryptedAndAuthenticatedFragment)
        )
    }
    #[test]
    fn puzzle_solution_can_be_encoded_into_valid_octet() {
        assert_eq!(54, Into::<u8>::into(IkeV2PayloadType::PuzzleSolution))
    }
    #[test]
    fn unassigned_can_be_encoded_into_valid_octet() {
        assert_eq!(55, Into::<u8>::into(IkeV2PayloadType::Unassigned))
    }
    #[test]
    fn private_use_can_be_encoded_into_valid_octet() {
        assert_eq!(128, Into::<u8>::into(IkeV2PayloadType::PrivateUse))
    }
    #[test]
    fn no_next_payload_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::NoNextPayload, IkeV2PayloadType::from(0))
    }
    #[test]
    fn reserved_can_be_decoded_from_octet() {
        for i in 1..=32 {
            assert_eq!(IkeV2PayloadType::Reserved, IkeV2PayloadType::from(i))
        }
    }
    #[test]
    fn security_association_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(33),
            IkeV2PayloadType::SecurityAssociation
        )
    }
    #[test]
    fn key_exchange_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(34), IkeV2PayloadType::KeyExchange)
    }
    #[test]
    fn identification_initiator_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(35),
            IkeV2PayloadType::IdentificationInitiator
        )
    }
    #[test]
    fn identification_responder_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(36),
            IkeV2PayloadType::IdentificationResponder
        )
    }
    #[test]
    fn certificate_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(37), IkeV2PayloadType::Certificate)
    }
    #[test]
    fn certificate_request_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(38),
            IkeV2PayloadType::CertificateRequest
        )
    }
    #[test]
    fn authentication_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(39), IkeV2PayloadType::Authentication)
    }
    #[test]
    fn nonce_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(40), IkeV2PayloadType::Nonce)
    }
    #[test]
    fn notify_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(41), IkeV2PayloadType::Notify)
    }
    #[test]
    fn delete_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(42), IkeV2PayloadType::Delete)
    }
    #[test]
    fn vendor_id_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(43), IkeV2PayloadType::VendorId)
    }
    #[test]
    fn traffic_selector_initiator_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(44),
            IkeV2PayloadType::TrafficSelectorInitiator
        )
    }
    #[test]
    fn traffic_selector_responder_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(45),
            IkeV2PayloadType::TrafficSelectorResponder
        )
    }
    #[test]
    fn encrypted_and_authenticated_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(46),
            IkeV2PayloadType::EncryptedAndAuthenticated
        )
    }
    #[test]
    fn configuration_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(47), IkeV2PayloadType::Configuration)
    }
    #[test]
    fn extensible_authentication_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(48),
            IkeV2PayloadType::ExtensibleAuthentication
        )
    }
    #[test]
    fn generic_secure_password_method_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(49),
            IkeV2PayloadType::GenericSecurePasswordMethod
        )
    }
    #[test]
    fn group_identification_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(50),
            IkeV2PayloadType::GroupIdentification
        )
    }
    #[test]
    fn group_security_association_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(51),
            IkeV2PayloadType::GroupSecurityAssociation
        )
    }
    #[test]
    fn key_download_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(52), IkeV2PayloadType::KeyDownload)
    }
    #[test]
    fn encrypted_and_authenticated_fragment_can_be_decoded_from_octet() {
        assert_eq!(
            IkeV2PayloadType::from(53),
            IkeV2PayloadType::EncryptedAndAuthenticatedFragment
        )
    }
    #[test]
    fn puzzle_solution_can_be_decoded_from_octet() {
        assert_eq!(IkeV2PayloadType::from(54), IkeV2PayloadType::PuzzleSolution)
    }
    #[test]
    fn unassigned_can_be_decoded_from_octet() {
        for i in 55..=127 {
            assert_eq!(IkeV2PayloadType::from(i), IkeV2PayloadType::Unassigned)
        }
    }
    #[test]
    fn private_use_can_be_decoded_from_octet() {
        for i in 128..=255 {
            assert_eq!(IkeV2PayloadType::from(i), IkeV2PayloadType::PrivateUse)
        }
    }
}
