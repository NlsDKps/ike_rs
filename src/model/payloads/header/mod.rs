mod exchange_type;
mod flags;

pub use self::exchange_type::ExchangeType;
pub use self::flags::Flags;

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
    ike_sa_inititator_spi: IkeSaInitiatorSpi,
    ike_sa_responder_spi: IkeSaResponderSpi,
    next_payload: NextPayload,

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
    length: u32
}

/// Initiator's SPI (8 octets)
///
/// A value chosen by the initiator to identify a unique IKE Security Association. This value MUST
/// NOT be zero.
pub struct IkeSaInitiatorSpi {
    ike_sa_spi: String
}

/// Responder's SPI (8 octets)
///
/// A value chosen by the responder to identify a unique IKE Security Association. This value MUST
/// be zero in the first message of an IKE initial exchange (including repeats of that message
/// including a cookie).
pub struct IkeSaResponderSpi {
    ike_sa_spi: String
}

/// Next Payload (1 octet)
///
/// Indicates the type of payload that immediately follows the header. The format and value of each
/// payload are defined below.
pub enum NextPayload {

}

