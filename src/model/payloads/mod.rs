mod header;
mod next_payload;
mod security_association;

pub use self::header::{ExchangeType, Flags, Header};
pub use self::next_payload::NextPayload;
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
