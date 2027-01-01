//! Commands as read from the pipe between the browser and its worker.
#![no_main]
use libfuzzer_sys::fuzz_target;
use wega_protocol::{Command, read, write};

fuzz_target!(|data: &[u8]| {
    // The bytes as they are, for the length prefix, and as one well framed message.
    let _ = read::<Command>(&mut &data[..]);
    let mut framed = (data.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(data);
    if let Ok(Some(message)) = read::<Command>(&mut &framed[..]) {
        let _ = write(&mut std::io::sink(), &message);
    }
});
