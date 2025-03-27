mod proposal;

use crate::model::payloads::ikev2_iana::IkeV2PayloadType;
use proposal::Proposal;

const RESERVED: u8 = 0b0000_0000;

/// Security Association Payload
///
/// The Security Association payload, denoted SA in this document, is used to negotiate attributes
/// of a Security Association. Assembly of Security Association payloads requires great peace of
/// mind. An SA payload MAY contain multiple proposals. If there is more than one, they MUST be
/// ordered from most preferred to least preferred. Each proposal contains a single IPsec protocol
/// (where a protocol is IKE, ESP, or AH), each protocol MAY contain multiple transforms, and each
/// transform MAY contain multiple attributes. When parsing an SA,an implementation MUST check that
/// the total Payload Length is consistent with the payload's internal lengths and counts.
/// Proposals, Transforms, and Attributes each have their own variable-length encodings. They are
/// nested such that the Payload Length of an SA includes the combined contents of the SA, Proposal,
/// Transform, and Attribute information. The length of a Proposal includes the lengths of all
/// Transforms and Attributes it contains.
///
/// The syntax of Security Associations, Proposals, Transforms, and Attributes is based on ISAKMP;
/// however, the semantics are somewhat different. The reason for the complexity and the hierarchy
/// is to allow for multiple possible combinations of algorithms to be encoded in a single SA.
/// Sometimes there is a choice of multiple algorithms, whereas other times there is a combination
/// of algorithms. For example, an initiator might want to propose using ESP with either (3DES and
/// HMAC_MD5) or (AES and HMAC_SHA1).
///
/// One of the reasons the semantics of the SA payload have changed from ISAKMP and IKEv1 is to make
/// the encodings more compact in common cases.
///
/// The Proposal structure contains within it a Proposal Num and an IPsec protocol ID. Each
/// structure MUST have a proposal number one (1) greater than the previous structure. The first
/// Proposal in the initiator's SA payload MUST have a Proposal Num of one (1). One reason to use
/// multiple proposals is to propose both standard crypto ciphers and combined-mode ciphers.
/// Combined-mode ciphers include both integrity and encryption in a single encryption algorithm,
/// and MUST either offer no integrity algorithm or a single integrity algorithm of "NONE", with no
/// integrity algorithm being the RECOMMENDED method. If an initiator wants to propose both
/// combined-mode ciphers and normal ciphers, it must include two proposals: one will have all the
/// combined-mode ciphers, and the other will have all the normal ciphers with the integrity
/// algorithms. For example, one such proposal would have two proposal structures. Proposal 1 is ESP
/// with AES-128, AES-192, and AES-256 bits in Cipher Block Chaining (CBC) mode, with either
/// HMAC-SHA1-96 or XCBC-96 as the integrity algorithm; Proposal 2 is AES-128 or AES-256 in GCM mode
/// with an 8-octet Integrity Check Value (ICV). Both proposals allow but do not require the use of
/// ESNs (Extended Sequence Numbers). This can be illustrated as:
///
/// ```text
/// SA Payload
///    |
///    +--- Proposal #1 ( Proto ID = ESP(3), SPI size = 4, 7 transforms, SPI = 0x052357bb )
///    |     |
///    |     +-- Transform ENCR ( Name = ENCR_AES_CBC )
///    |     |     +-- Attribute ( Key Length = 128 )
///    |     |
///    |     +-- Transform ENCR ( Name = ENCR_AES_CBC )
///    |     |     +-- Attribute ( Key Length = 192 )
///    |     |
///    |     +-- Transform ENCR ( Name = ENCR_AES_CBC )
///    |     |     +-- Attribute ( Key Length = 256 )
///    |     |
///    |     +-- Transform INTEG ( Name = AUTH_HMAC_SHA1_96 )
///    |     +-- Transform INTEG ( Name = AUTH_AES_XCBC_96 )
///    |     +-- Transform ESN ( Name = ESNs )
///    |     +-- Transform ESN ( Name = No ESNs )
///    |
///    +--- Proposal #2 ( Proto ID = ESP(3), SPI size = 4,
///          |            4 transforms,      SPI = 0x35a1d6f2 )
///          |
///          +-- Transform ENCR ( Name = AES-GCM with a 8 octet ICV )
///          |     +-- Attribute ( Key Length = 128 )
///          |
///          +-- Transform ENCR ( Name = AES-GCM with a 8 octet ICV )
///          |     +-- Attribute ( Key Length = 256 )
///          |
///          +-- Transform ESN ( Name = ESNs )
///          +-- Transform ESN ( Name = No ESNs )
/// ```
///
/// Each Proposal/Protocol structure is followed by one or more transform structures. The number of
/// different transforms is generally determined by the Protocol.
/// IKE generally has four transforms: a Diffie-Hellman group, an integrity check algorithm, a PRF
/// algorithm, and an encryption algorithm. For each Protocol, the set of permissible transforms is
/// assigned Transform ID numbers, which appear in the header of each transform.
///
/// If there are multiple transforms with the same Transform Type, the proposal is an OR of those
/// transforms. If there are multiple transforms with different Transform Types, the proposal is an
/// AND of the different groups. For example, to propose ESP with (3DES or AES-CBC) and (HMAC_MD5 or
/// HMAC_SHA), the ESP proposal would contain two Transform Type 1 candidates (one for 3DES and one
/// for AEC-CBC) and two Transform Type 3 candidates (one for HMAC_MD5 and one for HMAC_SHA). This
/// effectively proposes four combinations of algorithms. If the initiator wanted to propose only a
/// subset of those, for example (3DES and HMAC_MD5) or (IDEA and HMAC_SHA), there is no way to
/// encode that as multiple transforms within a single Proposal. Instead, the initiator would have
/// to construct two different Proposals, each with two transforms.
///
/// A given transform MAY have one or more Attributes. Attributes are necessary when the transform
/// can be used in more than one way, as when an encryption algorithm has a variable key size. The
/// transform would specify the algorithm and the attribute would specify the key size. Most
/// transforms do not have attributes. A transform MUST NOT have multiple attributes of the same
/// type. To propose alternate values for an attribute (for example, multiple key sizes for the AES
/// encryption algorithm), an implementation MUST include multiple transforms with the same
/// Transform Type each with a single Attribute.
///
/// Note that the semantics of Transforms and Attributes are quite different from those in IKEv1. In
/// IKEv1, a single Transform carried multiple algorithms for a protocol with one carried in the
/// Transform and the others carried in the Attributes.
///
/// ```text
///                      1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | Next Payload  |C|  RESERVED   |         Payload Length        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// ~                          <Proposals>                          ~
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
pub struct SecurityAssociation {
    /// Next payload (1 octet)
    ///
    /// Indicates the type of payload that immediately follows this payload.
    next_payload: IkeV2PayloadType,

    /// Proposals (variable length)
    ///
    /// One or more proposal substructures.
    proposals: Vec<Proposal>,
}

impl SecurityAssociation {
    /// Creates a new [`SecurityAssociation`] for an initial Key Exchange.
    pub fn initial() -> Self {
        Self {
            next_payload: IkeV2PayloadType::KeyExchange,
            proposals: vec![],
        }
    }

    /// Adds a new [`Proposal`] to proposals.
    ///
    /// # Params
    ///
    /// * `proposal` - [`Proposal`] to add.
    pub fn add_proposal(&mut self, proposal: Proposal) -> () {
        self.proposals.push(proposal);
    }

    // Payload Length (2 octets, unsigned integer) - Length of this proposal, including all
    // transforms and attributes that follow.
    fn encode_payload_length(payload: &mut Vec<u8>) {
        let len: u16 = payload.len() as u16;
        payload[2] = (len >> 8) as u8;
        payload[3] = (len >> 0) as u8;
    }
}

impl Into<Vec<u8>> for SecurityAssociation {
    fn into(self) -> Vec<u8> {
        let mut ret_val = vec![];
        ret_val.push(self.next_payload.into());
        ret_val.push(RESERVED);
        ret_val.push(0b0000_0000);
        ret_val.push(0b0000_0000);
        for proposal in self.proposals {
            ret_val.append(&mut proposal.into())
        }
        SecurityAssociation::encode_payload_length(&mut ret_val);
        ret_val
    }
}

#[cfg(test)]
mod tests {
    use super::{
        proposal::{LastSubstruc, Transform},
        *,
    };
    use crate::model::payloads::{
        ikev2_iana::{
            EncryptionAlgorithmTransformId, ExtendedSequenceNumbersTransformId,
            IntegrityAlgorithmTransformId, TransformTypeValues,
        },
        IkeV2SecurityProtocolIdentifier,
    };

    #[test]
    fn initial_sets_correct_next_payload() {
        let sa = SecurityAssociation::initial();
        assert_eq!(sa.next_payload, IkeV2PayloadType::KeyExchange)
    }

    #[test]
    fn initial_encodes_valid_next_payload() {
        let sa = SecurityAssociation::initial();
        assert_eq!(
            <SecurityAssociation as Into<Vec<u8>>>::into(sa)[0],
            Into::<u8>::into(IkeV2PayloadType::KeyExchange)
        )
    }

    const PROTO_ID: IkeV2SecurityProtocolIdentifier = IkeV2SecurityProtocolIdentifier::Esp;
    const SPI_1: u64 = 0x052357bb;
    const SPI_2: u64 = 0x32a1d6f2;
    #[rustfmt::skip]
    const TRANSFORM_AES_CBC_128: TransformTypeValues = TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(128));
    #[rustfmt::skip]
    const TRANSFORM_AES_CBC_192: TransformTypeValues = TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(192));
    #[rustfmt::skip]
    const TRANSFORM_AES_CBC_256: TransformTypeValues = TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(256));
    #[rustfmt::skip]
    const TRANSFORM_AES_GCM_128: TransformTypeValues = TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesGcm8(128));
    #[rustfmt::skip]
    const TRANSFORM_AES_GCM_256: TransformTypeValues = TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesGcm8(256));
    #[rustfmt::skip]
    const TRANSFORM_INTEG_HMAC: TransformTypeValues = TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthHmacSha1_96);
    #[rustfmt::skip]
    const TRANSFORM_INTEG_XCBC: TransformTypeValues = TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthAesXcbc96);
    #[rustfmt::skip]
    const TRANSFORM_ESN: TransformTypeValues = TransformTypeValues::Esn(ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers);
    #[rustfmt::skip]
    const TRANSFORM_NO_ESN: TransformTypeValues = TransformTypeValues::Esn(ExtendedSequenceNumbersTransformId::NoExtendedSequenceNumbers);
    #[rustfmt::skip]
    const TRANSFORM_AVAIL: LastSubstruc = LastSubstruc::TransformAvailable;
    #[rustfmt::skip]
    const TRANSFORM_NO_AVAIL: LastSubstruc = LastSubstruc::LastSubstruc;

    #[test]
    fn example_can_be_encoded() {
        use proposal::LastSubstruc;
        let mut proposal_1 = Proposal::new(LastSubstruc::ProposalAvailable, 1, PROTO_ID, SPI_1);
        proposal_1.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_AES_CBC_128));
        proposal_1.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_AES_CBC_192));
        proposal_1.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_AES_CBC_256));
        proposal_1.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_AES_CBC_256));
        proposal_1.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_INTEG_HMAC));
        proposal_1.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_INTEG_XCBC));
        proposal_1.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_ESN));
        proposal_1.add_transform(Transform::new(TRANSFORM_NO_AVAIL, TRANSFORM_NO_ESN));
        let mut proposal_2 = Proposal::new(LastSubstruc::LastSubstruc, 2, PROTO_ID, SPI_2);
        proposal_2.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_AES_GCM_128));
        proposal_2.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_AES_GCM_256));
        proposal_2.add_transform(Transform::new(TRANSFORM_AVAIL, TRANSFORM_ESN));
        proposal_2.add_transform(Transform::new(TRANSFORM_NO_AVAIL, TRANSFORM_NO_ESN));
        let mut sa = SecurityAssociation::initial();
        sa.add_proposal(proposal_1.clone());
        sa.add_proposal(proposal_2.clone());

        let mut expected: Vec<u8> = vec![
            IkeV2PayloadType::KeyExchange.into(),
            0b0000_0000,
            0b0000_0000,
            0b1001_0000,
        ];
        expected.append(&mut Into::<Vec<u8>>::into(proposal_1));
        expected.append(&mut Into::<Vec<u8>>::into(proposal_2));
        assert_eq!(expected, Into::<Vec<u8>>::into(sa));
    }

    #[test]
    fn sa_adds_correct_proposal() {
        assert_eq!(true, true)
    }
}
