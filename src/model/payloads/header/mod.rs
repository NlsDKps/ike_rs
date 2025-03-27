mod exchange_type;
mod flags;

pub use self::exchange_type::ExchangeType;
pub use self::flags::Flags;
use crate::model::payloads::ikev2_iana::IkeV2PayloadType;

/// The IKE Header
///
/// IKE messages use UDP ports 500 and/or 4500, with one IKE message per UDP datagram.  Information
/// from the beginning of the packet through the UDP header is largely ignored except that the IP
/// addresses and UDP ports from the headers are reversed and used for return packets. When sent on
/// UDP port 500, IKE messages begin immediately following the UDP header.  When sent on UDP port
/// 4500, IKE messages have prepended four octets of zeros.  These four octets of zeros are not part
/// of the IKE message and are not included in any of the length fields or checksums defined by IKE.
/// Each IKE message begins with the IKE header, denoted HDR in this document.  Following the header
/// are one or more IKE payloads each identified by a Next Payload field in the preceding payload.
/// Payloads are identified in the order in which they appear in an IKE message by looking in the
/// Next Payload field in the IKE header, and subsequently according to the Next Payload field in
/// the IKE payload itself until a Next Payload field of zero indicates that no payloads follow.
/// If a payload of type "Encrypted" is found, that payload is decrypted and its contents parsed as
/// additional payloads.  An Encrypted payload MUST be the last payload in a packet and an Encrypted
/// payload MUST NOT contain another Encrypted payload.
///
/// The responder's SPI in the header identifies an instance of an IKE Security Association.  It is
/// therefore possible for a single instance of IKE to multiplex distinct sessions with multiple
/// peers, including multiple sessions per peer.
///
/// All multi-octet fields representing integers are laid out in big endian order (also known as
/// "most significant byte first", or "network byte order").
///
/// ```text
/// The format of the IKE header is shown in Figure 4.
///                     1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                       IKE SA Initiator's SPI                  |
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                       IKE SA Responder's SPI                  |
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  Next Payload | MjVer | MnVer | Exchange Type |     Flags     |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                          Message ID                           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                            Length                             |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
pub struct Header {
    /// Initiator's SPI (8 octets)
    ///
    /// A value chosen by the initiator to identify a unique IKE Security Association. This value
    /// MUST NOT be zero.
    ike_sa_initiator_spi: u64,

    /// Responder's SPI (8 octets)
    ///
    /// A value chosen by the responder to identify a unique IKE Security Association. This value
    /// MUST be zero in the first message of an IKE initial exchange (including repeats of that
    /// message including a cookie).
    ike_sa_responder_spi: u64,

    /// Next Payload (1 octet)
    ///
    /// Indicates the type of payload that immediately follows the header.
    next_payload: IkeV2PayloadType,

    /// Version (1 octet)
    ///
    /// Indicates the version of the IKE protocol in use. The major version implemented by this IKE
    /// is provided in [`crate::MAJOR_VERSION`], the minor version is provided in
    /// [`crate::MINOR_VERSION`]. If a message is received with a major version greater than
    /// [`crate::MAJOR_VERSION`], this IKE will reject the message with an INVALID_MAJOR_VERSION
    /// notification message. This IKE will ignore the minor version number of received messages.
    version: u8,

    /// Exchange Type (1 octet)
    exchange_type: ExchangeType,

    /// Flags (1 octet)
    flags: Flags,

    /// Message ID (4 octets, unsigned integer)
    ///
    /// Message identifier used to control retransmission of lost packets and matching of requests
    /// and responses. It is essential to the security of the protocol because it is used to prevent
    /// message replay attacks.
    message_id: u32,

    /// Length (4 octets, unsigned integer)
    ///
    /// Length of the total message (header + payloads) in octets.
    length: u32,
}

impl Header {
    pub fn new(
        ike_sa_initiator_spi: u64,
        ike_sa_responder_spi: u64,
        next_payload: IkeV2PayloadType,
        exchange_type: ExchangeType,
        flags: Flags,
        message_id: u32,
        length: u32,
    ) -> Self {
        let version = crate::MAJOR_VERSION | crate::MINOR_VERSION;
        Self {
            ike_sa_initiator_spi,
            ike_sa_responder_spi,
            version,
            next_payload,
            exchange_type,
            flags,
            message_id,
            length,
        }
    }

    /// Encode value into `Vec<u8>` with capacity of 4 octets.
    fn encode_u32(value: u32) -> Vec<u8> {
        let mut ret_val = Vec::with_capacity(4);
        ret_val.push((value >> 24) as u8);
        ret_val.push((value >> 16) as u8);
        ret_val.push((value >> 8) as u8);
        ret_val.push((value) as u8);
        ret_val
    }

    /// Encode value into `Vec<u8>` with capacity of 8 octets.
    fn encode_u64(value: u64) -> Vec<u8> {
        let mut ret_val = Vec::with_capacity(8);
        ret_val.push((value >> 56) as u8);
        ret_val.push((value >> 48) as u8);
        ret_val.push((value >> 40) as u8);
        ret_val.push((value >> 32) as u8);
        ret_val.push((value >> 24) as u8);
        ret_val.push((value >> 16) as u8);
        ret_val.push((value >> 8) as u8);
        ret_val.push((value) as u8);
        ret_val
    }

    /// Encodes the Initiator's SPI.
    ///
    /// # Returns
    /// Returns `Vec<u8>` of length 8 octets.
    fn encode_init_spi(&self) -> Vec<u8> {
        Self::encode_u64(self.ike_sa_initiator_spi)
    }

    /// Encodes the Responders's SPI.
    ///
    /// # Returns
    /// Returns `Vec<u8>` of length 8 octets.
    fn encode_resp_spi(&self) -> Vec<u8> {
        Self::encode_u64(self.ike_sa_responder_spi)
    }

    /// Encodes the Message ID.
    ///
    /// # Returns
    /// Returns `Vec<u8>` of length 4 octets.
    fn encode_message_id(&self) -> Vec<u8> {
        Self::encode_u32(self.message_id)
    }

    /// Encodes the Length.
    ///
    /// # Returns
    /// Returns `Vec<u8>` of length 4 octets.
    fn encode_length(&self) -> Vec<u8> {
        Self::encode_u32(self.length)
    }
}

impl Into<Vec<u8>> for Header {
    fn into(self) -> Vec<u8> {
        let mut ret_val = vec![];
        ret_val.append(&mut self.encode_init_spi());
        ret_val.append(&mut self.encode_resp_spi());
        ret_val.push(self.next_payload.into());
        ret_val.push(self.version);
        ret_val.push(self.exchange_type.into());
        ret_val.push(self.flags.into());
        ret_val.append(&mut self.encode_message_id());
        ret_val.append(&mut self.encode_length());
        ret_val
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IKE_SA_INITIATOR_SPI: u64 = 1;
    const IKE_SA_RESPONDER_SPI: u64 = 0;
    const NEXT_PAYLOAD: IkeV2PayloadType = IkeV2PayloadType::SecurityAssociation;
    const VERSION: u8 = 0b0010_0000;
    const EXCHANGE_TYPE: ExchangeType = ExchangeType::IkeSaInit;
    const MESSAGE_ID: u32 = 0;
    const LENGTH: u32 = 0;
    const FLAGS: Flags = Flags::new(false, false, true);

    #[test]
    fn correctly_encodes_u32() {
        let spi = 0b0000_0001_0010_0011_0100_0101_0110_0111;
        let expected = vec![0b0000_0001, 0b0010_0011, 0b0100_0101, 0b0110_0111];
        assert_eq!(Header::encode_u32(spi), expected)
    }

    #[test]
    fn correctly_encodes_u64() {
        let spi = 0b0000_0001_0010_0011_0100_0101_0110_0111_1000_1001_1010_1011_1100_1101_1110_1111;
        let expected = vec![
            0b0000_0001,
            0b0010_0011,
            0b0100_0101,
            0b0110_0111,
            0b1000_1001,
            0b1010_1011,
            0b1100_1101,
            0b1110_1111,
        ];
        assert_eq!(Header::encode_u64(spi), expected)
    }

    #[test]
    fn correctly_encodes_init_spi() {
        let header = Header::new(
            IKE_SA_INITIATOR_SPI,
            IKE_SA_RESPONDER_SPI,
            NEXT_PAYLOAD,
            EXCHANGE_TYPE,
            FLAGS,
            MESSAGE_ID,
            LENGTH,
        );
        let expected = vec![
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0001,
        ];
        assert_eq!(header.encode_init_spi(), expected)
    }

    #[test]
    fn correctly_encodes_resp_spi() {
        let header = Header::new(
            IKE_SA_INITIATOR_SPI,
            IKE_SA_RESPONDER_SPI,
            NEXT_PAYLOAD,
            EXCHANGE_TYPE,
            FLAGS,
            MESSAGE_ID,
            LENGTH,
        );
        let expected = vec![
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
            0b0000_0000,
        ];
        assert_eq!(header.encode_resp_spi(), expected)
    }

    #[test]
    fn correctly_encodes_message_id() {
        let message_id = 0b0000_0001_0010_0011_0100_0101_0110_0111;
        let header = Header::new(
            IKE_SA_INITIATOR_SPI,
            IKE_SA_RESPONDER_SPI,
            NEXT_PAYLOAD,
            EXCHANGE_TYPE,
            FLAGS,
            message_id,
            LENGTH,
        );
        let expected = vec![0b0000_0001, 0b0010_0011, 0b0100_0101, 0b0110_0111];
        assert_eq!(header.encode_message_id(), expected)
    }

    #[test]
    fn correctly_encodes_length() {
        let length = 0b0000_0001_0010_0011_0100_0101_0110_0111;
        let header = Header::new(
            IKE_SA_INITIATOR_SPI,
            IKE_SA_RESPONDER_SPI,
            NEXT_PAYLOAD,
            EXCHANGE_TYPE,
            FLAGS,
            MESSAGE_ID,
            length,
        );
        let expected = vec![0b0000_0001, 0b0010_0011, 0b0100_0101, 0b0110_0111];
        assert_eq!(header.encode_length(), expected)
    }

    mod ike_sa_init_udp500 {
        use super::*;

        #[test]
        fn encodes_correct_on_initial_exchange() {
            let header = Header::new(
                IKE_SA_INITIATOR_SPI,
                IKE_SA_RESPONDER_SPI,
                NEXT_PAYLOAD,
                EXCHANGE_TYPE,
                FLAGS,
                MESSAGE_ID,
                LENGTH,
            );
            let expected: Vec<u8> = vec![
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0001,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0010_0001,
                0b0010_0000,
                0b0010_0010,
                0b0000_1000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
                0b0000_0000,
            ];
            assert_eq!(<Header as Into<Vec<u8>>>::into(header), expected)
        }
    }
}
