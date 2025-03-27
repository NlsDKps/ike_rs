use super::{ikev2_iana::IkeV2PayloadType, RESERVED};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericPayloadHeader {
    /// # Next Payload (1 octet)
    ///
    /// Identifier for the payload type of the next payload in the message. If the current payload
    /// is the last in the message, then this field will be 0. This field provides a "chaining"
    /// capability whereby additional payloads can be added to a message by appending each one to
    /// the end of the message and setting the Next Payload field of the preceding payload to
    /// indicate the new payload's type.
    /// An Encrypted payload, which must always be the last payload of a message, is an exception.
    /// It contains data structures in the format of additional payloads. In the header of an
    /// Encrypted payload, the Next Payload field is set to the payload type of the first contained
    /// payload (instead of 0); conversely, the Next Payload field of the last contained payload is
    /// set to zero. The payload type values are listed here.
    next_payload: IkeV2PayloadType,

    /// # Critical (1 bit)
    ///
    /// MUST be set to zero if the sender wants the recipient to skip this payload if it does not
    /// understand the payload type code in the Next Payload field of the previous payload. MUST be
    /// set to one if the sender wants the recipient to reject this entire message if it does not
    /// understand the payload type. MUST be ignored by the recipient if the recipient understands
    /// the payload type code. MUST be set to zero for payload types defined in this document. Note
    /// that the critical bit applies to the current payload rather than the "next" payload whose
    /// type code appears in the first octet. The reasoning behind not setting the critical bit for
    /// payloads defined in this document is that all implementations MUST understand all payload
    /// types defined in this document and therefore must ignore the critical bit's value. Skipped
    /// payloads are expected to have valid Next Payload and Payload Length fields.
    /// See [Section 2.5](https://datatracker.ietf.org/doc/html/rfc7296#autoid-23) for more
    /// information on this bit.
    critical: bool,

    /// # Payload Length (2 octets, unsigned integer)
    ///
    /// Length in octets of the current payload, including the generic payload header.
    payload_length: u16,
}

impl GenericPayloadHeader {
    /// Constructor
    pub fn new(next_payload: IkeV2PayloadType, critical: bool) -> Self {
        Self {
            next_payload,
            critical,
            payload_length: 0,
        }
    }

    /// Returns encoded size of this struct in octets.
    pub fn get_size(&self) -> u16 {
        4
    }
    pub fn set_payload_length(&mut self, payload_length: u16) -> () {
        self.payload_length = payload_length
    }
}

impl Into<Vec<u8>> for GenericPayloadHeader {
    /// Encodes [`GenericPayloadHeader`] into octets as follows:
    /// ```text
    ///  0                   1                   2                   3
    ///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// | Next Payload  |C|  RESERVED   |         Payload Length        |
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// ```
    fn into(self) -> Vec<u8> {
        let mut ret_val = vec![];
        ret_val.push(self.next_payload.into());
        let second_octet = match self.critical {
            true => RESERVED | 0b1000_0000,
            false => RESERVED,
        };
        ret_val.push(second_octet);
        ret_val.push(0b0000_0000);
        ret_val.push(0b0000_0000);
        ret_val[2] = (self.payload_length >> 8) as u8;
        ret_val[3] = (self.payload_length >> 0) as u8;
        ret_val
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correctly_encodes_non_critical_next_payload_sa_42_length() {
        let expected = vec![0b0010_0001, 0b0000_0000, 0b0000_0000, 0b0010_1010];
        let mut gh = GenericPayloadHeader::new(IkeV2PayloadType::SecurityAssociation, false);
        gh.set_payload_length(42);
        assert_eq!(expected, Into::<Vec<u8>>::into(gh))
    }

    #[test]
    fn correctly_encodes_critical_next_payload_sa_42_length() {
        let expected = vec![0b0010_0001, 0b1000_0000, 0b0000_0000, 0b0010_1010];
        let mut gh = GenericPayloadHeader::new(IkeV2PayloadType::SecurityAssociation, true);
        gh.set_payload_length(42);
        assert_eq!(expected, Into::<Vec<u8>>::into(gh))
    }
}
