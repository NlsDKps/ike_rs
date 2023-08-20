mod ike_sa_init;

/// IKE_AUTH
///
/// This message authenticates the previous messages, exchange identities and certificates, and
/// establish the first Child SA.
///
/// # Protection
///
/// * `Confidentiality` - Parts of this message are encrypted.
/// * `Integrity` - Parts of this message are integrity protected.
pub mod ike_auth {
    use crate::model::payloads::{EncryptedAndAuthenticated, Header};
    pub struct IkeAuthReq {
        hdr: Header,
        sk: EncryptedAndAuthenticated,
    }

    pub struct IkeAuthResp {
        hdr: Header,
        sk: EncryptedAndAuthenticated,
    }
}
