//! Optional codec 3 encoder. Keep the normal builder independent of the
//! nRF52 Upkr fork and its newer Rust toolchain.
use anyhow::{ensure, Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};

fn upkr(input: &[u8], mode: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("upkr")
        .args(["--nrf52", mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("install the OTAFIX nRF52 version of upkr for in-place-upkr")?;
    let write = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "upkr --nrf52 {mode} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    write?;
    Ok(output.stdout)
}

// The detools geometry precedes this stream in clear. The last chunk is
// implicitly short. An equal size means verbatim bytes, including a final
// incompressible fragment. Never use the Thumb address filter on a patch.
pub(crate) fn append_frames(out: &mut Vec<u8>, body: &[u8]) -> Result<()> {
    ensure!(
        (1..=1_048_576).contains(&body.len()),
        "invalid Upkr body size"
    );
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    for chunk in body.chunks(4096) {
        let compressed = upkr(chunk, "-4")?;
        let stored = if compressed.len() < chunk.len() {
            ensure!(
                !compressed.is_empty() && upkr(&compressed, "-d")? == chunk,
                "upkr --nrf52 failed round trip"
            );
            &compressed[..]
        } else {
            chunk
        };
        out.extend_from_slice(&(stored.len() as u16).to_le_bytes());
        out.extend_from_slice(stored);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_invalid_lengths_before_invoking_encoder() {
        let mut output = vec![];
        assert!(append_frames(&mut output, &[]).is_err());
        assert!(append_frames(&mut output, &vec![0; 1_048_577]).is_err());
        assert!(output.is_empty());
    }

    #[test]
    fn compressed_frame_and_verbatim_tail() {
        if Command::new("upkr").arg("--help").output().is_err() {
            eprintln!("install nRF52 upkr to exercise the optional encoder");
            return;
        }
        let mut input = vec![0x77; 4096];
        input.push(0xa5);
        let mut out = vec![0x12];
        append_frames(&mut out, &input).unwrap();
        assert_eq!(out[0], 0x12);
        assert_eq!(u32::from_le_bytes(out[1..5].try_into().unwrap()), 4097);
        let size = u16::from_le_bytes(out[5..7].try_into().unwrap()) as usize;
        assert!(size > 0 && size < 4096);
        assert_eq!(upkr(&out[7..7 + size], "-d").unwrap(), &input[..4096]);
        assert_eq!(out[7 + size..], [1, 0, 0xa5]);
    }
}
