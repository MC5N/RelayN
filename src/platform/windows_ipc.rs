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
            CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ,
            GENERIC_WRITE, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_CREATION_DISPOSITION,
            FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING,
            PIPE_ACCESS_DUPLEX,
        },
        System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
            PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        System::Threading::{CreateEventW, WaitForSingleObject, INFINITE},
        System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
    },
};

use crate::core::ipc::{Command, Envelope, Reply, IPC_VERSION};

pub const PIPE_NAME: &str = r"\\.\pipe\relay-routing-v2";
#[cfg(not(test))]
const PIPE_NAME_W: PCWSTR = w!(r"\\.\pipe\relay-routing-v2");
// Never bind or send test requests to a running RelayN service.
#[cfg(test)]
const PIPE_NAME_W: PCWSTR = w!(r"\\.\pipe\relay-routing-test-v2");
const MAX_FRAME_SIZE: u32 = 1024 * 1024;
const BUFFER_SIZE: u32 = 64 * 1024;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_ACK: u8 = 0xA5;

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
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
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
        connect_named_pipe(self.handle.raw())?;

        let result = (|| {
            let request: Envelope<Command> =
                read_message_until(self.handle.raw(), deadline_after(IPC_IO_TIMEOUT))?;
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
            write_message_until(self.handle.raw(), &response, deadline_after(IPC_IO_TIMEOUT))?;
            let mut ack = [0];
            read_exact_until(self.handle.raw(), &mut ack, deadline_after(IPC_IO_TIMEOUT))?;
            if ack[0] != REPLY_ACK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid named-pipe response acknowledgement",
                ));
            }
            Ok(())
        })();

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
                FILE_FLAG_OVERLAPPED,
                None,
            )
        }
        .map_err(|error| io_other(format!("CreateFileW failed: {error}")))?;

        Ok(Self {
            handle: PipeHandle::new(handle)?,
        })
    }

    pub fn request(&self, request_id: impl Into<String>, command: Command) -> io::Result<Reply> {
        self.request_with_timeout(request_id, command, IPC_IO_TIMEOUT)
    }

    fn request_with_timeout(
        &self,
        request_id: impl Into<String>,
        command: Command,
        timeout: Duration,
    ) -> io::Result<Reply> {
        let deadline = deadline_after(timeout);
        let request = Envelope {
            version: IPC_VERSION,
            request_id: request_id.into(),
            body: command,
        };
        write_message_until(self.handle.raw(), &request, deadline)?;
        let response: Envelope<Reply> = read_message_until(self.handle.raw(), deadline)?;
        if response.version != IPC_VERSION {
            return Err(io_other(format!(
                "unsupported IPC version {}",
                response.version
            )));
        }
        write_all_until(self.handle.raw(), &[REPLY_ACK], deadline)?;
        Ok(response.body)
    }
}

fn read_message_until<T: serde::de::DeserializeOwned>(
    handle: HANDLE,
    deadline: Instant,
) -> io::Result<T> {
    let mut length = [0u8; 4];
    read_exact_until(handle, &mut length, deadline)?;
    let length = u32::from_le_bytes(length);
    if length == 0 || length > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid IPC frame length {length}"),
        ));
    }
    let mut payload = vec![0u8; length as usize];
    read_exact_until(handle, &mut payload, deadline)?;
    serde_json::from_slice(&payload).map_err(|error| io_other(format!("invalid IPC JSON: {error}")))
}

fn write_message_until<T: serde::Serialize>(
    handle: HANDLE,
    message: &T,
    deadline: Instant,
) -> io::Result<()> {
    let payload = serde_json::to_vec(message)
        .map_err(|error| io_other(format!("IPC JSON encode failed: {error}")))?;
    let length = u32::try_from(payload.len()).map_err(|_| io_other("IPC frame is too large"))?;
    if length == 0 || length > MAX_FRAME_SIZE {
        return Err(io_other("IPC frame is outside the accepted size range"));
    }
    write_all_until(handle, &length.to_le_bytes(), deadline)?;
    write_all_until(handle, &payload, deadline)
}

fn read_exact_until(handle: HANDLE, buffer: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        let read = overlapped_read(handle, &mut buffer[offset..], deadline)?;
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

fn write_all_until(handle: HANDLE, buffer: &[u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < buffer.len() {
        let written = overlapped_write(handle, &buffer[offset..], deadline)?;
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

fn deadline_after(timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(365 * 24 * 60 * 60))
}

fn remaining_ms(deadline: Instant) -> io::Result<u32> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "named-pipe operation timed out",
        ));
    }
    Ok(remaining.as_millis().clamp(1, u32::MAX as u128) as u32)
}

fn create_io_event() -> io::Result<PipeHandle> {
    let event = unsafe { CreateEventW(None, true, false, None) }
        .map_err(|error| io_other(format!("CreateEventW failed: {error}")))?;
    PipeHandle::new(event)
}

fn wait_for_overlapped(
    handle: HANDLE,
    event: HANDLE,
    overlapped: &OVERLAPPED,
    deadline: Option<Instant>,
) -> io::Result<u32> {
    let timeout = match deadline {
        Some(deadline) => remaining_ms(deadline)?,
        None => INFINITE,
    };
    let wait = unsafe { WaitForSingleObject(event, timeout) };
    if wait == WAIT_TIMEOUT {
        let _ = unsafe { CancelIoEx(handle, Some(overlapped)) };
        let _ = unsafe { WaitForSingleObject(event, INFINITE) };
        let mut ignored = 0;
        let _ = unsafe { GetOverlappedResult(handle, overlapped, &mut ignored, false) };
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "named-pipe operation timed out",
        ));
    }
    if wait != WAIT_OBJECT_0 {
        return Err(last_error("WaitForSingleObject failed"));
    }
    let mut transferred = 0;
    unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, false) }
        .map_err(|error| io_other(format!("GetOverlappedResult failed: {error}")))?;
    Ok(transferred)
}

fn overlapped_read(handle: HANDLE, buffer: &mut [u8], deadline: Instant) -> io::Result<u32> {
    let event = create_io_event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.raw(),
        ..Default::default()
    };
    let result = unsafe { ReadFile(handle, Some(buffer), None, Some(&mut overlapped)) };
    match result {
        Ok(()) => {
            let mut transferred = 0;
            unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, false) }
                .map_err(|error| io_other(format!("ReadFile completion failed: {error}")))?;
            Ok(transferred)
        }
        Err(_error) if unsafe { GetLastError() } == ERROR_IO_PENDING => {
            wait_for_overlapped(handle, event.raw(), &overlapped, Some(deadline))
        }
        Err(error) => Err(io_other(format!("ReadFile failed: {error}"))),
    }
}

fn overlapped_write(handle: HANDLE, buffer: &[u8], deadline: Instant) -> io::Result<u32> {
    let event = create_io_event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.raw(),
        ..Default::default()
    };
    let result = unsafe { WriteFile(handle, Some(buffer), None, Some(&mut overlapped)) };
    match result {
        Ok(()) => {
            let mut transferred = 0;
            unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, false) }
                .map_err(|error| io_other(format!("WriteFile completion failed: {error}")))?;
            Ok(transferred)
        }
        Err(_error) if unsafe { GetLastError() } == ERROR_IO_PENDING => {
            wait_for_overlapped(handle, event.raw(), &overlapped, Some(deadline))
        }
        Err(error) => Err(io_other(format!("WriteFile failed: {error}"))),
    }
}

fn connect_named_pipe(handle: HANDLE) -> io::Result<()> {
    let event = create_io_event()?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.raw(),
        ..Default::default()
    };
    match unsafe { ConnectNamedPipe(handle, Some(&mut overlapped)) } {
        Ok(()) => Ok(()),
        Err(_error) if unsafe { GetLastError() } == ERROR_PIPE_CONNECTED => Ok(()),
        Err(_error) if unsafe { GetLastError() } == ERROR_IO_PENDING => {
            wait_for_overlapped(handle, event.raw(), &overlapped, None).map(|_| ())
        }
        Err(error) => Err(io_other(format!("ConnectNamedPipe failed: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Mutex, thread};

    static PIPE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn pipe_name_is_local_and_versioned() {
        assert!(PIPE_NAME.starts_with(r"\\.\pipe\"));
        assert!(PIPE_NAME.ends_with("-v2"));
    }

    #[test]
    fn named_pipe_round_trip_uses_real_transport() {
        let _test_lock = PIPE_TEST_LOCK.lock().unwrap();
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

    #[test]
    fn named_pipe_request_times_out_when_service_does_not_reply() {
        let _test_lock = PIPE_TEST_LOCK.lock().unwrap();
        let join = thread::spawn(move || -> io::Result<()> {
            let server = NamedPipeServer::bind()?;
            server.serve_once(|_| {
                thread::sleep(Duration::from_millis(200));
                Reply::Pong
            })
        });

        let client = NamedPipeClient::connect(Duration::from_secs(2)).expect("connect named pipe");
        let result =
            client.request_with_timeout("pipe-timeout", Command::Ping, Duration::from_millis(50));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(client);
        let _ = join.join().expect("server thread");
    }
}
