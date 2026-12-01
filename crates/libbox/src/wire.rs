//! Binary wire codecs matching `experimental/libbox/profile_import.go`, `remote_profile.go`,
//! and `h_libbox_test.go` byte-for-byte.

use std::io::{self, Cursor, Read, Write};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use url::Url;

pub const MESSAGE_TYPE_ERROR: u8 = 0;
pub const MESSAGE_TYPE_PROFILE_LIST: u8 = 1;
pub const MESSAGE_TYPE_PROFILE_CONTENT_REQUEST: u8 = 2;
pub const MESSAGE_TYPE_PROFILE_CONTENT: u8 = 3;

pub const PROFILE_TYPE_LOCAL: i32 = 0;
pub const PROFILE_TYPE_ICLOUD: i32 = 1;
pub const PROFILE_TYPE_REMOTE: i32 = 2;

pub fn write_uvarint(buf: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        buf.push((x as u8) | 0x80);
        x >>= 7;
    }
    buf.push(x as u8);
}

pub fn read_uvarint<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut x = 0u64;
    let mut s = 0u32;
    let mut b = [0u8; 1];
    for i in 0..10 {
        r.read_exact(&mut b)?;
        if b[0] < 0x80 {
            if i == 9 && b[0] > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "uvarint overflow",
                ));
            }
            return Ok(x | (u64::from(b[0]) << s));
        }
        x |= u64::from(b[0] & 0x7f) << s;
        s += 7;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "uvarint too long",
    ))
}

pub fn write_var_string(buf: &mut Vec<u8>, value: &str) {
    write_uvarint(buf, value.len() as u64);
    buf.extend_from_slice(value.as_bytes());
}

pub fn read_var_string<R: Read>(r: &mut R) -> io::Result<String> {
    let len = read_uvarint(r)? as usize;
    if len > (64 << 20) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "string length exceeds 64 MiB",
        ));
    }
    let mut raw = vec![0u8; len];
    r.read_exact(&mut raw)?;
    String::from_utf8(raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn encode_chunked_message(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn decode_length_chunk(data: &[u8]) -> io::Result<i32> {
    if data.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "length chunk requires 2 bytes",
        ));
    }
    Ok(i32::from(u16::from_be_bytes([data[0], data[1]])))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMessage {
    pub message: String,
}

impl ErrorMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.message.len());
        out.push(MESSAGE_TYPE_ERROR);
        write_var_string(&mut out, &self.message);
        out
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(data);
        let mut t = [0u8; 1];
        cur.read_exact(&mut t)?;
        if t[0] != MESSAGE_TYPE_ERROR {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid message",
            ));
        }
        let message = read_var_string(&mut cur)?;
        Ok(Self { message })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePreview {
    pub profile_id: i64,
    pub name: String,
    pub profile_type: i32,
}

#[derive(Debug, Clone, Default)]
pub struct ProfileEncoder {
    profiles: Vec<ProfilePreview>,
}

impl ProfileEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, profile: ProfilePreview) {
        self.profiles.push(profile);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(MESSAGE_TYPE_PROFILE_LIST);
        out.extend_from_slice(&(self.profiles.len() as u16).to_be_bytes());
        for p in &self.profiles {
            out.extend_from_slice(&p.profile_id.to_be_bytes());
            write_var_string(&mut out, &p.name);
            out.extend_from_slice(&p.profile_type.to_be_bytes());
        }
        out
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProfileDecoder {
    profiles: Vec<ProfilePreview>,
}

impl ProfileDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn decode(&mut self, data: &[u8]) -> io::Result<()> {
        let mut cur = Cursor::new(data);
        let mut t = [0u8; 1];
        cur.read_exact(&mut t)?;
        if t[0] != MESSAGE_TYPE_PROFILE_LIST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid message",
            ));
        }
        let mut count_b = [0u8; 2];
        cur.read_exact(&mut count_b)?;
        let count = u16::from_be_bytes(count_b) as usize;
        let mut list = Vec::with_capacity(count);
        for _ in 0..count {
            let mut id_b = [0u8; 8];
            cur.read_exact(&mut id_b)?;
            let name = read_var_string(&mut cur)?;
            let mut ty_b = [0u8; 4];
            cur.read_exact(&mut ty_b)?;
            list.push(ProfilePreview {
                profile_id: i64::from_be_bytes(id_b),
                name,
                profile_type: i32::from_be_bytes(ty_b),
            });
        }
        self.profiles = list;
        Ok(())
    }

    pub fn profiles(&self) -> &[ProfilePreview] {
        &self.profiles
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileContentRequest {
    pub profile_id: i64,
}

impl ProfileContentRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9);
        out.push(MESSAGE_TYPE_PROFILE_CONTENT_REQUEST);
        out.extend_from_slice(&self.profile_id.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(data);
        let mut t = [0u8; 1];
        cur.read_exact(&mut t)?;
        if t[0] != MESSAGE_TYPE_PROFILE_CONTENT_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid message",
            ));
        }
        let mut id_b = [0u8; 8];
        cur.read_exact(&mut id_b)?;
        Ok(Self {
            profile_id: i64::from_be_bytes(id_b),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileContent {
    pub name: String,
    pub profile_type: i32,
    pub config: String,
    pub remote_path: String,
    pub auto_update: bool,
    pub auto_update_interval: i32,
    pub last_updated: i64,
}

impl ProfileContent {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        write_var_string(&mut body, &self.name);
        body.extend_from_slice(&self.profile_type.to_be_bytes());
        write_var_string(&mut body, &self.config);
        if self.profile_type != PROFILE_TYPE_LOCAL {
            write_var_string(&mut body, &self.remote_path);
        }
        if self.profile_type == PROFILE_TYPE_REMOTE {
            body.push(u8::from(self.auto_update));
            body.extend_from_slice(&self.auto_update_interval.to_be_bytes());
            body.extend_from_slice(&self.last_updated.to_be_bytes());
        }

        let mut out = vec![MESSAGE_TYPE_PROFILE_CONTENT, 1u8];
        let mut gz = GzEncoder::new(out, Compression::default());
        gz.write_all(&body)?;
        out = gz.finish()?;
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(data);
        let mut hdr = [0u8; 2];
        cur.read_exact(&mut hdr)?;
        if hdr[0] != MESSAGE_TYPE_PROFILE_CONTENT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid message",
            ));
        }
        let version = hdr[1];
        let mut gz = GzDecoder::new(&data[2..]);
        let mut decompressed = Vec::new();
        gz.read_to_end(&mut decompressed)?;

        let mut r = Cursor::new(decompressed);
        let name = read_var_string(&mut r)?;
        let mut ty_b = [0u8; 4];
        r.read_exact(&mut ty_b)?;
        let profile_type = i32::from_be_bytes(ty_b);
        let config = read_var_string(&mut r)?;

        let mut remote_path = String::new();
        if profile_type != PROFILE_TYPE_LOCAL {
            remote_path = read_var_string(&mut r)?;
        }

        let mut auto_update = false;
        let mut auto_update_interval = 0i32;
        let mut last_updated = 0i64;
        if profile_type == PROFILE_TYPE_REMOTE
            || (version == 0 && profile_type != PROFILE_TYPE_LOCAL)
        {
            let mut au = [0u8; 1];
            r.read_exact(&mut au)?;
            auto_update = au[0] != 0;
            if version >= 1 {
                let mut iv = [0u8; 4];
                r.read_exact(&mut iv)?;
                auto_update_interval = i32::from_be_bytes(iv);
            }
            let mut lu = [0u8; 8];
            r.read_exact(&mut lu)?;
            last_updated = i64::from_be_bytes(lu);
        }

        Ok(Self {
            name,
            profile_type,
            config,
            remote_path,
            auto_update,
            auto_update_interval,
            last_updated,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRemoteProfile {
    pub name: String,
    pub url: String,
    pub host: String,
}

pub fn generate_remote_profile_import_link(name: &str, remote_url: &str) -> String {
    let mut u = Url::parse("sing-box://import-remote-profile").expect("static base url");
    u.query_pairs_mut().append_pair("url", remote_url);
    u.set_fragment(Some(name));
    u.to_string()
}

pub fn parse_remote_profile_import_link(import_link: &str) -> Result<ImportRemoteProfile, String> {
    let parsed = Url::parse(import_link).map_err(|e| e.to_string())?;
    let remote_str = parsed
        .query_pairs()
        .find(|(k, _)| k == "url")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let remote = Url::parse(&remote_str).map_err(|e| e.to_string())?;
    let host = match remote.port() {
        Some(p) => format!("{}:{p}", remote.host_str().unwrap_or_default()),
        None => remote.host_str().unwrap_or_default().to_string(),
    };
    let frag = parsed.fragment().unwrap_or_default();
    let name = if frag.is_empty() {
        host.clone()
    } else {
        frag.to_string()
    };
    Ok(ImportRemoteProfile {
        name,
        url: remote.to_string(),
        host,
    })
}
