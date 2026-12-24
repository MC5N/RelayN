//! Windows named-pipe transport for the versioned Relay IPC envelope.
//!
//! The transport owns framing and handle lifetime. Message validation remains in
//! `core::ipc`, so a future service can reuse the same wire contract over a test
//! stream without pulling Windows APIs into the policy layer.

use std::{
    io, thread,
    time::{Duration, Instant},
};

use windows::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::{
            CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        },
        Storage::FileSystem::{
            CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_CREATION_DISPOSITION,
            FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_MODE,
            OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        },
        System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
            PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
    },
};

use crate::core::ipc::{Command, Envelope, Reply, IPC_VERSION};

pub const PIPE_NAME: &str = r"\\.\pipe\relay-routing-v1";
#[cfg(not(test))]
const PIPE_NAME_W: PCWSTR = w!(r"\\.\pipe\relay-routing-v1");
// Never bind or send test requests to a running RelayN service.
#[cfg(test)]
const PIPE_NAME_W: PCWSTR = w!(r"\\.\pipe\relay-routing-test-v1");
const MAX_FRAME_SIZE: u32 = 1024 * 1024;
const BUFFER_SIZE: u32 = 64 * 1024;

fn io_other(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::Other, message.to_string())
}

fn last_error(context: &str) -> io::Error {
    let code = unsafe { GetLastError() };
    io_other(format!("{context} (Win32 error {})", code.0))
}

struct PipeHandle(HANDLE);

impl PipeHandle {
    fn new(handle: HANDLE) -> io::Result<Self> {
        if handle.is_invalid() {
            Err(last_error("invalid named-pipe handle"))
        } else {
            Ok(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

pub struct NamedPipeServer {
    handle: PipeHandle,
}

impl NamedPipeServer {
    pub fn bind() -> io::Result<Self> {
        let handle = unsafe {
            CreateNamedPipeW(
                PIPE_NAME_W,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                BUFFER_SIZE,
                BUFFER_SIZE,
                5_000,
                None,
            )
        };
        Ok(Self {
            handle: PipeHandle::new(handle)?,
        })
    }

    /// Accept one local client, process one request, then disconnect it.
    ///
    /// The service host can call this in a loop and add its own shutdown signal
    /// around the blocking accept. A single-request connection keeps lifecycle
    /// and rollback behavior deterministic for the UI/service boundary.
    pub fn serve_once<F>(&self, handler: F) -> io::Result<()>
    where
        F: FnOnce(Command) -> Reply,
    {
        let connect_result = unsafe { ConnectNamedPipe(self.handle.raw(), None) };
        if let Err(error) = connect_result {
            let code = unsafe { GetLastError() };
            if code != ERROR_PIPE_CONNECTED {
                return Err(io_other(format!("ConnectNamedPipe failed: {error}")));
            }
        }

        let mut result = (|| {
            let request: Envelope<Command> = read_message(self.handle.raw())?;
            let reply = if request.version != IPC_VERSION {
                Reply::Error {
                    message: format!("unsupported IPC version {}", request.version),
                }
            } else {
                handler(request.body)
            };
            let response = Envelope {
                version: IPC_VERSION,
                request_id: request.request_id,
                body: reply,
            };
            write_message(self.handle.raw(), &response)
        })();

        if result.is_ok() {
            result = unsafe { FlushFileBuffers(self.handle.raw()) }
                .map_err(|error| io_other(format!("FlushFileBuffers failed: {error}")));
        }

        let _ = unsafe { DisconnectNamedPipe(self.handle.raw()) };
        result
    }
}

pub struct NamedPipeClient {
    handle: PipeHandle,
}

impl NamedPipeClient {
    pub fn connect(timeout: Duration) -> io::Result<Self> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(last_error("WaitNamedPipeW timed out"));
            }
            let wait_ms = remaining.as_millis().clamp(1, u32::MAX as u128) as u32;
            let ready = unsafe { WaitNamedPipeW(PIPE_NAME_W, wait_ms) };
            if ready.0 != 0 {
                break;
            }
            let error = unsafe { GetLastError() };
            if error.0 != 2 && error.0 != 231 {
                return Err(io_other(format!(
                    "WaitNamedPipeW failed (Win32 error {})",
                    error.0
                )));
            }
            thread::sleep(Duration::from_millis(5));
        }

        let handle = unsafe {
            CreateFileW(
                PIPE_NAME_W,
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                FILE_CREATION_DISPOSITION(OPEN_EXISTING.0),
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }
        .map_err(|error| io_other(format!("CreateFileW failed: {error}")))?;

        Ok(Self {
            handle: PipeHandle::new(handle)?,
        })
    }

    pub fn request(&self, request_id: impl Into<String>, command: Command) -> io::Result<Reply> {
        let request = Envelope {
            version: IPC_VERSION,
            request_id: request_id.into(),
            body: command,
        };
        write_message(self.handle.raw(), &request)?;
        let response: Envelope<Reply> = read_message(self.handle.raw())?;
        if response.version != IPC_VERSION {
            return Err(io_other(format!(
                "unsupported IPC version {}",
                response.version
            )));
        }
        Ok(response.body)
    }
}

fn read_message<T: serde::de::DeserializeOwned>(handle: HANDLE) -> io::Result<T> {
    let mut length = [0u8; 4];
    read_exact(handle, &mut length)?;
    let length = u32::from_le_bytes(length);
    if length == 0 || length > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid IPC frame length {length}"),
        ));
    }
    let mut payload = vec![0u8; length as usize];
    read_exact(handle, &mut payload)?;
    serde_json::from_slice(&payload).map_err(|error| io_other(format!("invalid IPC JSON: {error}")))
}

fn write_message<T: serde::Serialize>(handle: HANDLE, message: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(message)
        .map_err(|error| io_other(format!("IPC JSON encode failed: {error}")))?;
    let length = u32::try_from(payload.len()).map_err(|_| io_other("IPC frame is too large"))?;
    if length == 0 || length > MAX_FRAME_SIZE {
        return Err(io_other("IPC frame is outside the accepted size range"));
    }
    write_all(handle, &length.to_le_bytes())?;
    write_all(handle, &payload)
}

fn read_exact(handle: HANDLE, buffer: &mut [u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        let mut read = 0u32;
        unsafe {
            ReadFile(handle, Some(&mut buffer[offset..]), Some(&mut read), None)
                .map_err(|error| io_other(format!("ReadFile failed: {error}")))?;
        }
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "named pipe closed",
            ));
        }
        offset += read as usize;
    }
    Ok(())
}

fn write_all(handle: HANDLE, buffer: &[u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        let mut written = 0u32;
        unsafe {
            WriteFile(handle, Some(&buffer[offset..]), Some(&mut written), None)
                .map_err(|error| io_other(format!("WriteFile failed: {error}")))?;
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "named pipe wrote zero bytes",
            ));
        }
        offset += written as usize;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn pipe_name_is_local_and_versioned() {
        assert!(PIPE_NAME.starts_with(r"\\.\pipe\"));
        assert!(PIPE_NAME.ends_with("-v1"));
    }

    #[test]
    fn named_pipe_round_trip_uses_real_transport() {
        let join = thread::spawn(move || -> io::Result<()> {
            let server = NamedPipeServer::bind().expect("bind named pipe");
            server.serve_once(|command| match command {
                Command::Ping => Reply::Pong,
                _ => Reply::Accepted,
            })
        });

        let client = NamedPipeClient::connect(Duration::from_secs(2)).expect("connect named pipe");
        let reply = client.request("pipe-test", Command::Ping);
        let server_result = join.join().expect("server thread");
        server_result.expect("serve one request");
        let reply = reply.expect("request over named pipe");
        assert_eq!(reply, Reply::Pong);
    }
}
