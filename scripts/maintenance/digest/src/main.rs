use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut length = [0u8; 8];
    while input.read(&mut length[..1])? != 0 {
        input.read_exact(&mut length[1..])?;
        let mut frame = input.by_ref().take(u64::from_le_bytes(length));
        let mut hash = blake3::Hasher::new();
        hash.update_reader(&mut frame)?;
        if frame.limit() != 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        output.write_all(hash.finalize().as_bytes())?;
        output.flush()?;
    }
    Ok(())
}
