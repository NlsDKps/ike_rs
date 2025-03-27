//! IKE_SA_INIT
//!
//! This module contains a pair of messages [`ike_sa_init::ike_sa_init_req`] and
//! [`ike_sa_init::ike_sa_init_resp`] which contain information to negotiate cryptographic
//! algorithms, exchange nonces and do a Diffie-Hellman exchange.

use crate::model::payloads::{CertReq, Header, KeyExchange, Nonce, SecurityAssociation};

pub struct IkeSaInitReq {
    /// IKE Header for this message.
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
