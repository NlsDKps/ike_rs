/// Extended Sequence Numbers Tranform ID
///
/// For Transform Type 5 [`super::TransformTypeValues::Esn`], the Transform IDs are defined in
/// this enum. Values are as defined in
/// [IKEV2IANA](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedSequenceNumbersTransformId {
    NoExtendedSequenceNumbers,
    ExtendedSequenceNumbers,
    Reserved,
}

impl Into<u16> for ExtendedSequenceNumbersTransformId {
    fn into(self) -> u16 {
        match self {
            Self::NoExtendedSequenceNumbers => 0,
            Self::ExtendedSequenceNumbers => 1,
            Self::Reserved => 65535,
        }
    }
}

impl From<u16> for ExtendedSequenceNumbersTransformId {
    fn from(value: u16) -> Self {
        match value {
            0 => Self::NoExtendedSequenceNumbers,
            1 => Self::ExtendedSequenceNumbers,
            2..=65535 => Self::Reserved,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_extended_sequence_numbers_can_be_encoded_into_octet() {
        assert_eq!(
            0,
            Into::<u16>::into(ExtendedSequenceNumbersTransformId::NoExtendedSequenceNumbers)
        )
    }
    #[test]
    fn extended_sequence_numbers_can_be_encoded_into_octet() {
        assert_eq!(
            1,
            Into::<u16>::into(ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers)
        )
    }
    #[test]
    fn reserved_can_be_encoded_into_octet() {
        assert_eq!(
            65535,
            Into::<u16>::into(ExtendedSequenceNumbersTransformId::Reserved)
        )
    }

    #[test]
    fn no_extended_sequence_numbers_can_be_decoded_from_octet() {
        assert_eq!(
            ExtendedSequenceNumbersTransformId::from(0),
            ExtendedSequenceNumbersTransformId::NoExtendedSequenceNumbers
        )
    }
    #[test]
    fn extended_sequence_numbers_can_be_decoded_from_octet() {
        assert_eq!(
            ExtendedSequenceNumbersTransformId::from(1),
            ExtendedSequenceNumbersTransformId::ExtendedSequenceNumbers
        )
    }
    #[test]
    fn reserved_can_be_decoded_from_octet() {
        for i in 2..=65535 {
            assert_eq!(
                ExtendedSequenceNumbersTransformId::from(i),
                ExtendedSequenceNumbersTransformId::Reserved
            )
        }
    }
}
