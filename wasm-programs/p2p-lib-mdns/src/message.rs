//! Encoding and decoding of the messages of multicast DNS. See RFC 1035 and RFC 6762.

use alloc::vec::Vec;
use core::net::Ipv6Addr;

/// Type of the `PTR` records.
pub const TYPE_PTR: u16 = 12;
/// Type of the `TXT` records.
const TYPE_TXT: u16 = 16;
/// Type of the `AAAA` records.
const TYPE_AAAA: u16 = 28;
/// Type of the `SRV` records.
const TYPE_SRV: u16 = 33;

/// Message sent or received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// `false` if the message is a query.
    pub is_response: bool,
    pub questions: Vec<Question>,
    /// If the message is a query, answers that its sender already knows. The records whose type isn't
    /// in [`RecordData`] are left out when decoding.
    pub records: Vec<Record>,
}

/// See [`Message::questions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// See [`Record::name`].
    pub name: Vec<u8>,
    pub record_type: u16,
}

/// See [`Message::records`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Labels of the name, each prefixed with its length as one byte, and followed with a 0. Always
    /// in lower case, as names are case-insensitive.
    pub name: Vec<u8>,
    /// How long the record is valid, in seconds. If it is 0, the record no longer exists.
    pub ttl: u32,
    pub data: RecordData,
}

/// See [`Record::data`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    /// Address of a machine.
    Aaaa(Ipv6Addr),
    /// Other name. When the name of the record is the one of a service, this is an instance of this
    /// service. See [`Record::name`].
    Ptr(Vec<u8>),
    /// Location of an instance of a service.
    Srv {
        port: u16,
        /// Name of the machine. See [`Record::name`].
        target: Vec<u8>,
    },
    /// Information about an instance of a service. None of the strings is longer than 255 bytes.
    Txt(Vec<Vec<u8>>),
}

/// Encodes a message.
///
/// # Panic
///
/// Panics if there are more than 65535 questions or records, or if a string or the data of a record
/// is too long.
pub fn encode(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    // The identifier is always 0. The flags indicate an authoritative response.
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&if message.is_response {
        [0x84, 0]
    } else {
        [0, 0]
    });
    for count in [message.questions.len(), message.records.len(), 0, 0] {
        let Ok(count) = u16::try_from(count) else {
            panic!("too many questions or records")
        };
        out.extend_from_slice(&count.to_be_bytes());
    }

    for question in &message.questions {
        out.extend_from_slice(&question.name);
        out.extend_from_slice(&question.record_type.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
    }

    for record in &message.records {
        let mut data = Vec::new();
        let record_type = match &record.data {
            RecordData::Aaaa(address) => {
                data.extend_from_slice(&address.octets());
                TYPE_AAAA
            }
            RecordData::Ptr(name) => {
                data.extend_from_slice(name);
                TYPE_PTR
            }
            RecordData::Srv { port, target } => {
                // The priority and the weight are 0.
                data.extend_from_slice(&[0; 4]);
                data.extend_from_slice(&port.to_be_bytes());
                data.extend_from_slice(target);
                TYPE_SRV
            }
            RecordData::Txt(strings) => {
                for string in strings {
                    let Ok(len) = u8::try_from(string.len()) else {
                        panic!("string too long")
                    };
                    data.push(len);
                    data.extend_from_slice(string);
                }
                if strings.is_empty() {
                    // The data must contain at least one string.
                    data.push(0);
                }
                TYPE_TXT
            }
        };
        out.extend_from_slice(&record.name);
        out.extend_from_slice(&record_type.to_be_bytes());
        // The highest bit indicates that there is no other record with the same name and type. It
        // must not be set for the instances of a service, as each machine has its own.
        let is_unique = message.is_response && record_type != TYPE_PTR;
        out.extend_from_slice(&[if is_unique { 0x80 } else { 0 }, 1]);
        out.extend_from_slice(&record.ttl.to_be_bytes());
        let Ok(data_len) = u16::try_from(data.len()) else {
            panic!("record too long")
        };
        out.extend_from_slice(&data_len.to_be_bytes());
        out.extend_from_slice(&data);
    }

    out
}

/// Decodes a message. Returns `None` if it is invalid.
pub fn decode(bytes: &[u8]) -> Option<Message> {
    let (header, _) = bytes.split_first_chunk::<12>()?;
    // The first bit indicates a response, and the next four are the kind of operation. The last four
    // are an error code. Messages where these aren't 0 must be ignored.
    if header[2] & 0x78 != 0 || header[3] & 0xf != 0 {
        return None;
    }
    let mut offset = header.len();

    let mut questions = Vec::new();
    for _ in 0..u16::from_be_bytes([header[4], header[5]]) {
        let (name, name_end) = decode_name(bytes, offset)?;
        let fields = bytes.get(name_end..)?.first_chunk::<4>()?;
        offset = name_end + fields.len();
        // The highest bit of the class asks for the answer to not be sent to the multicast group,
        // which can be ignored.
        if u16::from_be_bytes([fields[2] & 0x7f, fields[3]]) == 1 {
            questions.push(Question {
                name,
                record_type: u16::from_be_bytes([fields[0], fields[1]]),
            });
        }
    }

    let num_records = [6, 8, 10]
        .map(|index| u32::from(u16::from_be_bytes([header[index], header[index + 1]])))
        .into_iter()
        .sum::<u32>();
    let mut records = Vec::new();
    for _ in 0..num_records {
        let (name, name_end) = decode_name(bytes, offset)?;
        let fields = bytes.get(name_end..)?.first_chunk::<10>()?;
        let data_start = name_end + fields.len();
        offset = data_start + usize::from(u16::from_be_bytes([fields[8], fields[9]]));
        let data = bytes.get(data_start..offset)?;
        if u16::from_be_bytes([fields[2] & 0x7f, fields[3]]) != 1 {
            continue;
        }
        let data = match u16::from_be_bytes([fields[0], fields[1]]) {
            TYPE_AAAA => RecordData::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
            TYPE_PTR => RecordData::Ptr(decode_name(bytes, data_start)?.0),
            TYPE_SRV => RecordData::Srv {
                port: u16::from_be_bytes([*data.get(4)?, *data.get(5)?]),
                target: decode_name(bytes, data_start + 6)?.0,
            },
            TYPE_TXT => {
                let mut strings = Vec::new();
                let mut remaining = data;
                while let Some((len, after_len)) = remaining.split_first() {
                    let (string, after_string) = after_len.split_at_checked(usize::from(*len))?;
                    if !string.is_empty() {
                        strings.push(string.to_vec());
                    }
                    remaining = after_string;
                }
                RecordData::Txt(strings)
            }
            _ => continue,
        };
        records.push(Record {
            name,
            ttl: u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]),
            data,
        });
    }

    Some(Message {
        is_response: header[2] & 0x80 != 0,
        questions,
        records,
    })
}

/// Decodes the name that starts at the given offset, and returns it in the same format as
/// [`Record::name`], alongside with the offset of what follows it. Returns `None` if it is invalid.
fn decode_name(bytes: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut offset = start;
    // Offset of what follows the name, if a pointer has been found.
    let mut end = None;
    // The end of a name can be replaced with a pointer to an earlier part of the message. Each pointer
    // must point before the previous one, which guarantees that there is no infinite loop.
    let mut pointer_limit = start;
    loop {
        match *bytes.get(offset)? {
            0 => {
                name.push(0);
                return Some((name, end.unwrap_or(offset + 1)));
            }
            len @ 1..=63 => {
                let label_end = offset + 1 + usize::from(len);
                // The length is never modified, as it is smaller than the value of any letter.
                name.extend(
                    bytes
                        .get(offset..label_end)?
                        .iter()
                        .map(u8::to_ascii_lowercase),
                );
                // Names are at most 255 bytes long, including the final 0.
                if name.len() > 254 {
                    return None;
                }
                offset = label_end;
            }
            high @ 0xc0.. => {
                let low = *bytes.get(offset + 1)?;
                end.get_or_insert(offset + 2);
                offset = usize::from(u16::from_be_bytes([high & 0x3f, low]));
                if offset >= pointer_limit {
                    return None;
                }
                pointer_limit = offset;
            }
            64..=0xbf => return None,
        }
    }
}
