/// IKE_SA_INIT
///
/// This module contains a pair of messages [`ike_sa_init::ike_sa_init_req`] and
/// [`ike_sa_init::ike_sa_init_resp`] which contain information to negotiate cryptographic
/// algorithms, exchange nonces and do a Diffie-Hellman exchange.
pub mod ike_sa_init {
    use crate::model::payloads::{CertReq, Header, KeyExchange, Nonce, SecurityAssociation};
    pub struct IkeSaInitReq {
        hdr: Header,
        sa_i1: SecurityAssociation,
        ke_i: KeyExchange,
        n_i: Nonce,
    }

    pub struct IkeSaInitResp {
        hdr: Header,
        sa_r1: SecurityAssociation,
        ke_r: KeyExchange,
        n_r: Nonce,
        certreq: Option<CertReq>,
    }
}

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
