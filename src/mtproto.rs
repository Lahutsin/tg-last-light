use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use std::{collections::HashMap, net::Ipv4Addr, sync::LazyLock};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DcRoute {
    pub dc: u8,
    pub is_media: bool,
}

impl DcRoute {
    pub fn raw_dc(self) -> i16 {
        let dc = i16::from(self.dc);
        if self.is_media {
            -dc
        } else {
            dc
        }
    }
}

static TELEGRAM_RANGES: [(u32, u32); 4] = [
    (
        u32::from_be_bytes([185, 76, 151, 0]),
        u32::from_be_bytes([185, 76, 151, 255]),
    ),
    (
        u32::from_be_bytes([149, 154, 160, 0]),
        u32::from_be_bytes([149, 154, 175, 255]),
    ),
    (
        u32::from_be_bytes([91, 105, 192, 0]),
        u32::from_be_bytes([91, 105, 193, 255]),
    ),
    (
        u32::from_be_bytes([91, 108, 0, 0]),
        u32::from_be_bytes([91, 108, 255, 255]),
    ),
];

static IP_TO_DC: LazyLock<HashMap<Ipv4Addr, DcRoute>> = LazyLock::new(|| {
    let mut map = HashMap::new();

    macro_rules! insert {
        ($a:expr, $b:expr, $c:expr, $d:expr, $dc:expr, $media:expr) => {
            map.insert(
                Ipv4Addr::new($a, $b, $c, $d),
                DcRoute {
                    dc: $dc,
                    is_media: $media,
                },
            );
        };
    }

    insert!(149, 154, 175, 50, 1, false);
    insert!(149, 154, 175, 51, 1, false);
    insert!(149, 154, 175, 53, 1, false);
    insert!(149, 154, 175, 54, 1, false);
    insert!(149, 154, 175, 52, 1, true);

    insert!(149, 154, 167, 41, 2, false);
    insert!(149, 154, 167, 50, 2, false);
    insert!(149, 154, 167, 51, 2, false);
    insert!(149, 154, 167, 220, 2, false);
    insert!(95, 161, 76, 100, 2, false);
    insert!(149, 154, 167, 151, 2, true);
    insert!(149, 154, 167, 222, 2, true);
    insert!(149, 154, 167, 223, 2, true);
    insert!(149, 154, 162, 123, 2, true);

    insert!(149, 154, 175, 100, 3, false);
    insert!(149, 154, 175, 101, 3, false);
    insert!(149, 154, 175, 102, 3, true);

    insert!(149, 154, 167, 91, 4, false);
    insert!(149, 154, 167, 92, 4, false);
    insert!(149, 154, 164, 250, 4, true);
    insert!(149, 154, 166, 120, 4, true);
    insert!(149, 154, 166, 121, 4, true);
    insert!(149, 154, 167, 118, 4, true);
    insert!(149, 154, 165, 111, 4, true);

    insert!(91, 108, 56, 100, 5, false);
    insert!(91, 108, 56, 101, 5, false);
    insert!(91, 108, 56, 116, 5, false);
    insert!(91, 108, 56, 126, 5, false);
    insert!(149, 154, 171, 5, 5, false);
    insert!(91, 108, 56, 102, 5, true);
    insert!(91, 108, 56, 128, 5, true);
    insert!(91, 108, 56, 151, 5, true);

    map
});

pub fn is_telegram_ip(ip: &Ipv4Addr) -> bool {
    let value = u32::from(*ip);
    TELEGRAM_RANGES
        .iter()
        .any(|(lo, hi)| *lo <= value && value <= *hi)
}

pub fn known_dc_for_ip(ip: &Ipv4Addr) -> Option<DcRoute> {
    IP_TO_DC.get(ip).copied()
}

pub fn is_http_transport(data: &[u8]) -> bool {
    data.starts_with(b"POST ")
        || data.starts_with(b"GET ")
        || data.starts_with(b"HEAD ")
        || data.starts_with(b"OPTIONS ")
}

pub fn dc_from_init(data: &[u8]) -> Option<DcRoute> {
    if data.len() < 64 {
        return None;
    }

    let mut cipher = cipher_from_init(data)?;
    let mut keystream = [0_u8; 64];
    cipher.apply_keystream(&mut keystream);

    let mut plain_tail = [0_u8; 8];
    for (slot, (ciphertext, key)) in plain_tail
        .iter_mut()
        .zip(data[56..64].iter().zip(keystream[56..64].iter()))
    {
        *slot = ciphertext ^ key;
    }

    let proto = u32::from_le_bytes(plain_tail[0..4].try_into().ok()?);
    let dc_raw = i16::from_le_bytes(plain_tail[4..6].try_into().ok()?);

    if !matches!(proto, 0xEFEFEFEF | 0xEEEEEEEE | 0xDDDDDDDD) {
        return None;
    }

    let dc = dc_raw.unsigned_abs() as u8;
    if !(1..=5).contains(&dc) {
        return None;
    }

    Some(DcRoute {
        dc,
        is_media: dc_raw < 0,
    })
}

pub fn patch_init_dc(data: &[u8], patched_raw_dc: i16) -> Vec<u8> {
    if data.len() < 64 {
        return data.to_vec();
    }

    let Some(mut cipher) = cipher_from_init(data) else {
        return data.to_vec();
    };

    let mut keystream = [0_u8; 64];
    cipher.apply_keystream(&mut keystream);

    let mut patched = data.to_vec();
    let dc_bytes = patched_raw_dc.to_le_bytes();
    patched[60] = keystream[60] ^ dc_bytes[0];
    patched[61] = keystream[61] ^ dc_bytes[1];
    patched
}

pub struct MsgSplitter {
    cipher: Aes256Ctr,
}

impl MsgSplitter {
    pub fn new(init_data: &[u8]) -> Option<Self> {
        let mut cipher = cipher_from_init(init_data)?;
        let mut skip = [0_u8; 64];
        cipher.apply_keystream(&mut skip);
        Some(Self { cipher })
    }

    pub fn split(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut plain = chunk.to_vec();
        self.cipher.apply_keystream(&mut plain);

        let mut boundaries = Vec::new();
        let mut pos = 0_usize;

        while pos < plain.len() {
            let first = plain[pos];
            let message_len;

            if first == 0x7f {
                if pos + 4 > plain.len() {
                    break;
                }

                let raw = u32::from_le_bytes([plain[pos + 1], plain[pos + 2], plain[pos + 3], 0]);
                message_len = raw as usize * 4;
                pos += 4;
            } else {
                message_len = first as usize * 4;
                pos += 1;
            }

            if message_len == 0 || pos + message_len > plain.len() {
                break;
            }

            pos += message_len;
            boundaries.push(pos);
        }

        if boundaries.len() <= 1 {
            return vec![chunk.to_vec()];
        }

        let mut parts = Vec::with_capacity(boundaries.len() + 1);
        let mut prev = 0_usize;
        for boundary in boundaries {
            parts.push(chunk[prev..boundary].to_vec());
            prev = boundary;
        }

        if prev < chunk.len() {
            parts.push(chunk[prev..].to_vec());
        }

        parts
    }
}

fn cipher_from_init(data: &[u8]) -> Option<Aes256Ctr> {
    if data.len() < 56 {
        return None;
    }

    Aes256Ctr::new_from_slices(&data[8..40], &data[40..56]).ok()
}

#[cfg(test)]
mod tests {
    use super::{cipher_from_init, dc_from_init, is_telegram_ip, patch_init_dc, DcRoute};
    use ctr::cipher::StreamCipher;
    use std::net::Ipv4Addr;

    fn build_init(proto: u32, dc_raw: i16) -> Vec<u8> {
        let mut data = vec![0_u8; 64];

        for (index, byte) in data[8..40].iter_mut().enumerate() {
            *byte = index as u8;
        }
        for (index, byte) in data[40..56].iter_mut().enumerate() {
            *byte = (index as u8) + 32;
        }

        let mut cipher = cipher_from_init(&data).expect("expected valid cipher");
        let mut keystream = [0_u8; 64];
        cipher.apply_keystream(&mut keystream);

        let mut plain_tail = [0_u8; 8];
        plain_tail[0..4].copy_from_slice(&proto.to_le_bytes());
        plain_tail[4..6].copy_from_slice(&dc_raw.to_le_bytes());
        plain_tail[6] = 0x11;
        plain_tail[7] = 0x22;

        for index in 0..8 {
            data[56 + index] = plain_tail[index] ^ keystream[56 + index];
        }

        data
    }

    #[test]
    fn telegram_ranges_are_detected() {
        assert!(is_telegram_ip(&Ipv4Addr::new(149, 154, 167, 220)));
        assert!(is_telegram_ip(&Ipv4Addr::new(91, 108, 56, 100)));
        assert!(!is_telegram_ip(&Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn dc_is_extracted_from_mtproto_init() {
        let init = build_init(0xEFEFEFEF, -4);
        assert_eq!(
            dc_from_init(&init),
            Some(DcRoute {
                dc: 4,
                is_media: true,
            })
        );
    }

    #[test]
    fn dc_patch_rewrites_raw_dc_bytes() {
        let init = build_init(0xEFEFEFEF, 0);
        let patched = patch_init_dc(
            &init,
            DcRoute {
                dc: 2,
                is_media: true,
            }
            .raw_dc(),
        );
        assert_eq!(
            dc_from_init(&patched),
            Some(DcRoute {
                dc: 2,
                is_media: true,
            })
        );
    }

    #[test]
    fn raw_dc_encodes_media_flag() {
        assert_eq!(
            DcRoute {
                dc: 4,
                is_media: false,
            }
            .raw_dc(),
            4
        );
        assert_eq!(
            DcRoute {
                dc: 4,
                is_media: true,
            }
            .raw_dc(),
            -4
        );
    }
}
