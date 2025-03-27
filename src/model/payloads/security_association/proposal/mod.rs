mod last_substruc;
mod transform;

pub use self::last_substruc::LastSubstruc;
pub use self::transform::Transform;

use crate::model::payloads::ikev2_iana::EncryptionAlgorithmTransformId;
use crate::model::payloads::ikev2_iana::ExtendedSequenceNumbersTransformId;
use crate::model::payloads::ikev2_iana::IntegrityAlgorithmTransformId;
use crate::model::payloads::ikev2_iana::TransformTypeValues;
use crate::model::payloads::IkeV2SecurityProtocolIdentifier;
use crate::model::payloads::RESERVED;

/// Proposal Substructure
///
/// ```text
///                      1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | Last Substruc |   RESERVED    |         Proposal Length       |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | Proposal Num  |  Protocol ID  |    SPI Size   |Num  Transforms|
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ~                        SPI (variable)                         ~
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// ~                        <Transforms>                           ~
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// Last Substruc (1 octet)
    ///
    /// Specifies whether or not this is the last Proposal Substructure in the SA.
    last_substruc: LastSubstruc,

    /// Proposal Num (1 octet)
    ///
    /// When a proposal is made, the first proposal in an SA payload MUST be 1, and subsequent
    /// proposals MUST be one more than the previous proposal (indicating an OR of the two
    /// proposals). When a proposal is accepted, the proposal number in the SA payload MUST match
    /// the number on the proposal sent that was accepted.
    proposal_num: u8,

    /// Protocol ID (1 octet)
    ///
    /// Specifies the IPsec protocol identifier for the current negotiation.
    protocol_id: IkeV2SecurityProtocolIdentifier,

    /// SPI (variable)
    ///
    /// The sending entity's SPI. Even if the SPI Size is not a multiple of 4 octets, there is no
    /// padding applied to the payload. When the SPI Size field is zero, this field is not present
    /// in the Security Association payload.
    spi: u64,

    /// Transforms (variable)
    ///
    /// One or more transform substructures.
    transforms: Vec<Transform>,
}

impl Proposal {
    /// Constructor.
    ///
    /// Creates a new [`Proposal`].
    ///
    /// # Params
    ///
    /// * `last_substruc` - [`LastSubstruc`] indicating whether this is the last [`Proposal`].
    /// * `proposal_num` - Number of this [`Proposal`] in the SA.
    /// * `protocol_id` - [`IkeV2SecurityProtocolIdentifier`] indicating the security protocol of this protocol.
    /// * `spi` - SPI field of this [`Proposal`]
    pub fn new(
        last_substruc: LastSubstruc,
        proposal_num: u8,
        protocol_id: IkeV2SecurityProtocolIdentifier,
        spi: u64,
    ) -> Self {
        let transforms = vec![];
        Self {
            last_substruc,
            proposal_num,
            protocol_id,
            spi,
            transforms,
        }
    }

    fn add_encr(&mut self, encr: Vec<EncryptionAlgorithmTransformId>) -> () {
        for elem in encr {
            self.add_transform(Transform::new(
                LastSubstruc::TransformAvailable,
                TransformTypeValues::Encr(elem),
            ));
        }
    }

    fn add_integ(&mut self, integ: Vec<IntegrityAlgorithmTransformId>) -> () {
        for elem in integ {
            self.add_transform(Transform::new(
                LastSubstruc::TransformAvailable,
                TransformTypeValues::Integ(elem),
            ));
        }
    }

    fn add_esn(&mut self, esn: Vec<ExtendedSequenceNumbersTransformId>) -> () {
        let num_esn = esn.len();
        let mut i = 0;
        for elem in esn {
            let last_substruc = match i < num_esn - 1 {
                true => LastSubstruc::TransformAvailable,
                false => LastSubstruc::LastSubstruc,
            };
            self.add_transform(Transform::new(
                last_substruc,
                TransformTypeValues::Esn(elem),
            ));
            i += 1;
        }
    }

    /// AH generally has two transforms: Extended Sequence Numbers (ESNs) and an integrity check
    /// algorithm.
    pub fn new_ah(
        last_substruc: LastSubstruc,
        proposal_num: u8,
        spi: u64,
        integ: Vec<IntegrityAlgorithmTransformId>,
        esn: Vec<ExtendedSequenceNumbersTransformId>,
    ) -> Self {
        let mut ret_val = Self::new(
            last_substruc,
            proposal_num,
            IkeV2SecurityProtocolIdentifier::Ah,
            spi,
        );
        ret_val.add_integ(integ);
        ret_val.add_esn(esn);
        ret_val
    }

    /// ESP generally has three: ESN, an encryption algorithm, and an integrity check algorithm.
    pub fn new_esn(
        last_substruc: LastSubstruc,
        proposal_num: u8,
        spi: u64,
        encr: Vec<EncryptionAlgorithmTransformId>,
        integ: Vec<IntegrityAlgorithmTransformId>,
        esn: Vec<ExtendedSequenceNumbersTransformId>,
    ) -> Self {
        let mut ret_val = Self::new(
            last_substruc,
            proposal_num,
            IkeV2SecurityProtocolIdentifier::Esp,
            spi,
        );
        ret_val.add_encr(encr);
        ret_val.add_integ(integ);
        ret_val.add_esn(esn);
        ret_val
    }

    /// Adds a new tranform to the [`Proposal`].
    ///
    /// # Params
    ///
    /// * `transform` - Transform to add to transforms.
    pub fn add_transform(&mut self, transform: Transform) -> () {
        self.transforms.push(transform);
    }

    /// Checks if this structure is the first structure of a SA proposal.
    fn is_initial(&self) -> bool {
        self.proposal_num == 1
    }

    /// SPI Size
    ///
    /// For an initial IKE SA negotiation, this field MUST be zero; the SPI is obtained from the
    /// outer header. During subsequent negotiations, it is equal to the size, in octets, of the
    /// SPI of the corresponding protocol (8 for IKE, 4 for ESP and AH).
    fn calculate_spi_size(&self) -> u8 {
        if self.is_initial() {
            0
        } else {
            match self.protocol_id {
                IkeV2SecurityProtocolIdentifier::Ike => 8,
                IkeV2SecurityProtocolIdentifier::Ah | IkeV2SecurityProtocolIdentifier::Esp => 4,
                _ => 0,
            }
        }
    }

    /// Num Transforms
    ///
    /// Specifies the number of transforms in this proposal.
    fn calculate_num_transforms(&self) -> u8 {
        self.transforms.len() as u8
    }

    /// Calculate the SPI of [[`Proposal`]]. Since the proposal is sent as part of the IKE
    /// protocol, this has the length of 64 bit.
    fn spi(&self) -> Vec<u8> {
        let mut ret_val: Vec<u8> = vec![];
        if !self.is_initial() {
            if self.protocol_id == IkeV2SecurityProtocolIdentifier::Ike {
                ret_val.push((self.spi >> 56) as u8);
                ret_val.push((self.spi >> 48) as u8);
                ret_val.push((self.spi >> 40) as u8);
                ret_val.push((self.spi >> 32) as u8);
            }
            ret_val.push((self.spi >> 24) as u8);
            ret_val.push((self.spi >> 16) as u8);
            ret_val.push((self.spi >> 8) as u8);
            ret_val.push((self.spi >> 0) as u8);
        }
        ret_val
    }

    /// Reads the SPI value from given aray.
    fn get_spi(value: &[u8]) -> u64 {
        let mut spi: u64 = 0;
        let size = value.len() - 1;
        for i in 0..=size {
            spi += (value[size - i] as u64) << 8 * i;
        }
        spi
    }

    /// Reads `num` transforms from given array into a [`Transform`] vector.
    fn get_transforms(value: &[u8], num: u8) -> Vec<Transform> {
        let value = value.to_vec();
        let mut transforms = vec![];
        let mut offset = 0;
        for _ in 0..num {
            println!("Offset: {offset}");
            let transform = Transform::from(&value[offset..]);
            offset += transform.calc_size();
            transforms.push(transform);
            println!("Offset: {offset}");
            if transform.last_substruc() == LastSubstruc::LastSubstruc {
                break;
            }
        }
        transforms
    }
}

impl Into<Vec<u8>> for Proposal {
    fn into(self) -> Vec<u8> {
        let mut ret_val: Vec<u8> = vec![];
        ret_val.push(self.last_substruc.into());
        ret_val.push(RESERVED);
        ret_val.push(0b0000_0000); // Proposal length, calculate later
        ret_val.push(0b0000_0000); // Proposal length, calculate later
        ret_val.push(self.proposal_num);
        ret_val.push(self.protocol_id.into());
        let spi_size = self.calculate_spi_size();
        ret_val.push(spi_size);
        ret_val.push(self.calculate_num_transforms());
        ret_val.append(&mut self.spi());
        for transform in self.transforms {
            ret_val.append(&mut Into::<Vec<u8>>::into(transform))
        }

        // Proposal Length (2 octets, unsigned integer) - Length of this proposal, including all
        //   transforms and attributes that follow.
        let len: u16 = ret_val.len() as u16;
        ret_val[2] = (len >> 8) as u8;
        ret_val[3] = (len >> 0) as u8;

        ret_val
    }
}

impl From<&[u8]> for Proposal {
    fn from(value: &[u8]) -> Self {
        let last_substruc = LastSubstruc::from(value[0] as u8);
        let proposal_length = ((value[2] as usize) << 8) | value[3] as usize;
        let proposal_num = value[4] as u8;
        let protocol_id = IkeV2SecurityProtocolIdentifier::from(value[5] as u8);
        let spi_size = value[6] as usize;
        let spi = match spi_size != 0 {
            true => Self::get_spi(&value[8..(8 + spi_size)]),
            false => 0,
        };
        let num_transforms = value[7] as u8;
        let transforms =
            Self::get_transforms(&value[(8 + spi_size)..proposal_length], num_transforms);
        Self {
            last_substruc,
            proposal_num,
            protocol_id,
            spi,
            transforms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::payloads::ikev2_iana::{
        EncryptionAlgorithmTransformId, ExtendedSequenceNumbersTransformId,
        IntegrityAlgorithmTransformId, TransformTypeValues,
    };

    #[rustfmt::skip]
    const TRANSFORM_0: transform::Transform = Transform::new( LastSubstruc::TransformAvailable, TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(128)),);

    #[rustfmt::skip]
    const TRANSFORM_1: transform::Transform = Transform::new( LastSubstruc::TransformAvailable, TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(192)),);

    #[rustfmt::skip]
    const TRANSFORM_2: transform::Transform = Transform::new( LastSubstruc::TransformAvailable, TransformTypeValues::Encr(EncryptionAlgorithmTransformId::EncrAesCbc(256)),);

    #[rustfmt::skip]
    const TRANSFORM_3: transform::Transform = Transform::new( LastSubstruc::TransformAvailable, TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthHmacSha1_96),);

    #[rustfmt::skip]
    const TRANSFORM_4: transform::Transform = Transform::new( LastSubstruc::TransformAvailable, TransformTypeValues::Integ(IntegrityAlgorithmTransformId::AuthAesXcbc96),);

    #[rustfmt::skip]
    const TRANSFORM_5: transform::Transform = Transform::new( LastSubstruc::TransformAvailable, TransformTypeValues::Esn(ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers),);

    #[rustfmt::skip]
    const TRANSFORM_6: transform::Transform = Transform::new(LastSubstruc::LastSubstruc, TransformTypeValues::Esn(ExtendedSequenceNumbersTransformId::NoExtendedSequenceNumbers),);

    #[test]
    #[rustfmt::skip]
    fn example_can_be_encoded_into_valid() {
        let expected: Vec<u8> = vec![
              2, 0, 0, 84,
            123, 1, 8,  7,
              0, 0, 0,  0, 0, 0, 0, 234,
              3, 0, 0, 12, 1, 0, 0,  12, 128, 14, 0, 128,
              3, 0, 0, 12, 1, 0, 0,  12, 128, 14, 0, 192,
              3, 0, 0, 12, 1, 0, 0,  12, 128, 14, 1,   0,
              3, 0, 0,  8, 3, 0, 0,   2,
              3, 0, 0,  8, 3, 0, 0,   5,
              3, 0, 0,  8, 5, 0, 0,   1,
              0, 0, 0,  8, 5, 0, 0,   0,
        ];
        let proposal = Proposal {
            last_substruc: LastSubstruc::ProposalAvailable,
            proposal_num: 123,
            protocol_id: IkeV2SecurityProtocolIdentifier::Ike,
            spi: 234,
            transforms: vec![TRANSFORM_0, TRANSFORM_1, TRANSFORM_2, TRANSFORM_3, TRANSFORM_4, TRANSFORM_5, TRANSFORM_6],
        };
        assert_eq!(expected, Into::<Vec<u8>>::into(proposal))
    }

    #[test]
    #[rustfmt::skip]
    fn example_can_be_decoded() {
        const EXAMPLE: &'static [u8] = &[
            0x02, 0x00, 0x00, 0x54,
            0x7b, 0x01, 0x08, 0x07,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xea,
            0x03, 0x00, 0x00, 0x0C, 0x01, 0x00, 0x00, 0x0c, 0x80, 0x0e, 0x00, 0x80,
            0x03, 0x00, 0x00, 0x0C, 0x01, 0x00, 0x00, 0x0c, 0x80, 0x0e, 0x00, 0xc0,
            0x03, 0x00, 0x00, 0x0C, 0x01, 0x00, 0x00, 0x0c, 0x80, 0x0e, 0x01, 0x00,
            0x03, 0x00, 0x00, 0x08, 0x03, 0x00, 0x00, 0x02,
            0x03, 0x00, 0x00, 0x08, 0x03, 0x00, 0x00, 0x05,
            0x03, 0x00, 0x00, 0x08, 0x05, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x08, 0x05, 0x00, 0x00, 0x00,
        ];
        let expected = Proposal {
            last_substruc: LastSubstruc::ProposalAvailable,
            proposal_num: 123,
            protocol_id: IkeV2SecurityProtocolIdentifier::Ike,
            spi: 234,
            transforms: vec![
                TRANSFORM_0,
                TRANSFORM_1,
                TRANSFORM_2,
                TRANSFORM_3,
                TRANSFORM_4,
                TRANSFORM_5,
                TRANSFORM_6,
            ],
        };
        assert_eq!(expected, Proposal::from(EXAMPLE))
    }

    #[test]
    #[rustfmt::skip]
    fn new_ah_sets_correct_last_substruct_for_transforms() {
    let last_substruc = LastSubstruc::LastSubstruc;
    let proposal_num = 2;
        let spi = 123;
        let integ = vec![IntegrityAlgorithmTransformId::AuthAes128Gmac, IntegrityAlgorithmTransformId::AuthAes192Gmac, IntegrityAlgorithmTransformId::AuthAes256Gmac];
        let esn = vec![ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers, ExtendedSequenceNumbersTransformId::NoExtendedSequenceNumbers];
        let proposal = Proposal::new_ah(last_substruc, proposal_num, spi, integ, esn);
        assert_eq!(proposal.transforms.last(), Some(&Transform::new(LastSubstruc::LastSubstruc, TransformTypeValues::Esn(ExtendedSequenceNumbersTransformId::NoExtendedSequenceNumbers))))
    }
}
