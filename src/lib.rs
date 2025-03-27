//! * MUST listen on UDP, port 500.
//! * MUST listens on UDP, port 4500 with 4 zeroes as prefix.
//!
//! * MUST be able to send, receive and process message of length 1280 octets.
//! * SHOULD be able to send, receive and process message of length 3000 octets.
//! * Need to be aware of maximum UDP message size, MAY be able to shorten messages by leaving out
//!   some certificates or cryptographic suite proposals if that will keep messages below the
//!   maximum.

const MAJOR_VERSION: u8 = 0b0010_0000; // 2
const MINOR_VERSION: u8 = 0b0000_0000; // 0

mod controller;
pub mod model;
