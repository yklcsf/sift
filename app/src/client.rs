//! Talks to the service over its named pipe.

use std::{
    fs::OpenOptions,
    io::{BufRead, BufReader, Write},
    thread,
    time::{Duration, Instant},
};

use sift_core::protocol::{Request, Response, PIPE};

const PIPE_BUSY: i32 = 231;
const FILE_NOT_FOUND: i32 = 2;
const PATIENCE: Duration = Duration::from_secs(2);

pub fn send(request: &Request) -> Result<Response, String> {
    let start = Instant::now();
    let mut pipe = loop {
        match OpenOptions::new().read(true).write(true).open(PIPE) {
            Ok(pipe) => break pipe,
            // Between two clients the pipe is briefly busy or missing.
            Err(e) if matches!(e.raw_os_error(), Some(PIPE_BUSY | FILE_NOT_FOUND)) && start.elapsed() < PATIENCE => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return Err("Sift hizmetine ulaşılamıyor.".into()),
        }
    };
    let mut text = serde_json::to_string(request).map_err(|e| e.to_string())?;
    text.push('\n');
    pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    let mut answer = String::new();
    BufReader::new(pipe).read_line(&mut answer).map_err(|e| e.to_string())?;
    serde_json::from_str(&answer).map_err(|_| "Hizmetten anlaşılmayan bir yanıt geldi.".into())
}
