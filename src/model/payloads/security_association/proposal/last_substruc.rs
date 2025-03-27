/// Last Substruc
///
/// Specifies whether or not the given Proposal is the last Proposal Substructure in the SA. This
/// field has a value of 0 if this was the last Proposal Substructure, and a value of 2 if there are
/// more Proposal Substructures. This syntax is inherited from ISAKMP, but is unnecessary because
/// the last Proposal could be identified from the length of the SA. The value (2) corresponds to a
/// payload type of Proposal in IKEv1, and the first four octets of the Proposal structure are
/// designed to look somewhat like the header of a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastSubstruc {
    /// This proposal is the last Proposal Substructure.
    LastSubstruc,

    /// There are more Proposal Substructures available.
    ProposalAvailable,

    /// There are more Transform Substructures available.
    TransformAvailable,
}

impl Into<u8> for LastSubstruc {
    fn into(self) -> u8 {
        match self {
            Self::LastSubstruc => 0,
            Self::ProposalAvailable => 2,
            Self::TransformAvailable => 3,
        }
    }
}

impl From<u8> for LastSubstruc {
    fn from(value: u8) -> Self {
        match value {
            2 => Self::ProposalAvailable,
            3 => Self::TransformAvailable,
            _ => Self::LastSubstruc,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_substruc_can_be_encoded_into_valid_octet() {
        assert_eq!(0, Into::<u8>::into(LastSubstruc::LastSubstruc))
    }
    #[test]
    fn proposal_available_can_be_encoded_into_valid_octet() {
        assert_eq!(2, Into::<u8>::into(LastSubstruc::ProposalAvailable))
    }
    #[test]
    fn transform_available_can_be_encoded_into_valid_octet() {
        assert_eq!(3, Into::<u8>::into(LastSubstruc::TransformAvailable))
    }

    #[test]
    fn last_substruc_can_be_decoded_from_valid_octet() {
        assert_eq!(LastSubstruc::from(0), LastSubstruc::LastSubstruc)
    }
    #[test]
    fn proposal_available_can_be_decoded_from_valid_octet() {
        assert_eq!(LastSubstruc::from(2), LastSubstruc::ProposalAvailable)
    }
    #[test]
    fn transform_available_can_be_decoded_from_valid_octet() {
        assert_eq!(LastSubstruc::from(3), LastSubstruc::TransformAvailable)
    }
}
