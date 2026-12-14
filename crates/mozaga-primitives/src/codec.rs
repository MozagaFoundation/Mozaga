//! Bounded canonical binary codec. Readers never allocate past the remaining
//! input; every variable-length field has a cap.

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    #[error("unexpected end of input")]
    Eof,
    #[error("trailing bytes after value")]
    Trailing,
    #[error("field {0} exceeds its limit")]
    TooLong(&'static str),
    #[error("field {0} is not canonical")]
    NonCanonical(&'static str),
    #[error("unsupported version {0}")]
    Version(u16),
    #[error("invalid value for {0}")]
    Invalid(&'static str),
}

#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.remaining() < n {
            return Err(CodecError::Eof);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// `u32` length prefix, then at most `max` bytes.
    pub fn bytes_u32(&mut self, max: usize, field: &'static str) -> Result<&'a [u8], CodecError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(CodecError::TooLong(field));
        }
        self.take(n)
    }

    /// `u16` length prefix, then a minimal big-endian uint.
    pub fn biguint(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<num_bigint::BigUint, CodecError> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(CodecError::TooLong(field));
        }
        let b = self.take(n)?;
        if b.first() == Some(&0) {
            return Err(CodecError::NonCanonical(field));
        }
        Ok(num_bigint::BigUint::from_bytes_be(b))
    }

    pub fn finish(self) -> Result<(), CodecError> {
        if self.remaining() != 0 {
            return Err(CodecError::Trailing);
        }
        Ok(())
    }
}

pub fn put_bytes_u32(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

pub fn put_biguint(out: &mut Vec<u8>, v: &num_bigint::BigUint) {
    let b = if num_traits::Zero::is_zero(v) {
        Vec::new()
    } else {
        v.to_bytes_be()
    };
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(&b);
}
