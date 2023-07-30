mod header;
mod security_association;

pub use self::header::{Header, ExchangeType, Flags};
pub use self::security_association::SecurityAssociation;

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
