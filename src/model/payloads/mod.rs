mod generic_payload_header;
mod header;
pub mod ikev2_iana;
mod key_exchange;
mod security_association;

pub use self::header::{ExchangeType, Flags, Header};
pub use self::ikev2_iana::IkeV2SecurityProtocolIdentifier;
pub use self::security_association::SecurityAssociation;

/// RESERVED (7 bits)
///
/// MUST be sent as zero; MUST be ignored on receipt.
const RESERVED: u8 = 0b0000_0000;

pub struct KeyExchange {}
pub struct Nonce {}
pub struct CertReq {}
pub struct EncryptedAndAuthenticated {}
pub enum Notify {
    NoProposalChosen,
    TsUnacceptable,
    SinglePairRequired,
    InternalAddressFailure,
    FailedCpRequired,
    InvalidKePayload,
}
