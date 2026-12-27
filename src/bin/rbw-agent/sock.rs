use anyhow::Context as _;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

#[cfg(unix)]
pub type Conn = tokio::net::UnixStream;
#[cfg(windows)]
pub type Conn = tokio::net::windows::named_pipe::NamedPipeServer;

pub struct Sock(Conn);

impl Sock {
    pub fn new(s: Conn) -> Self {
        Self(s)
    }

    pub async fn send(
        &mut self,
        res: &rbw::protocol::Response,
    ) -> anyhow::Result<()> {
        if let rbw::protocol::Response::Error { error } = res {
            log::warn!("{error}");
        }

        let Self(sock) = self;
        sock.write_all(
            serde_json::to_string(res)
                .context("failed to serialize message")?
                .as_bytes(),
        )
        .await
        .context("failed to write message to socket")?;
        sock.write_all(b"\n")
            .await
            .context("failed to write message to socket")?;
        Ok(())
    }

    /// Closing a Windows pipe can throw away a reply that has not been read yet, so this waits for the other side.
    #[cfg(windows)]
    pub async fn finish(self) {
        use tokio::io::AsyncReadExt as _;
        let Self(mut sock) = self;
        let mut rest = [0; 64];
        let gone = async {
            while matches!(sock.read(&mut rest).await, Ok(n) if n > 0) {}
        };
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(10), gone)
                .await;
    }

    pub async fn recv(
        &mut self,
    ) -> anyhow::Result<std::result::Result<rbw::protocol::Request, String>>
    {
        let Self(sock) = self;
        let mut buf = tokio::io::BufStream::new(sock);
        let mut line = String::new();
        buf.read_line(&mut line)
            .await
            .context("failed to read message from socket")?;
        if line.is_empty() {
            return Ok(Err(String::new()));
        }
        Ok(serde_json::from_str(&line)
            .map_err(|e| format!("failed to parse message: {e}")))
    }
}

pub type Conns =
    std::pin::Pin<Box<dyn futures::Stream<Item = std::io::Result<Conn>> + Send>>;

#[cfg(windows)]
pub fn listen() -> anyhow::Result<Conns> {
    let first = rbw::windows::serve(true).context("failed to listen on pipe")?;
    std::fs::write(rbw::dirs::pid_file(), std::process::id().to_string())
        .context("failed to write pid file")?;
    Ok(Box::pin(futures::stream::unfold(first, |mut server| async move {
        loop {
            // A client that leaves before we get here is an error, but only for that client.
            let connected = server.connect().await;
            // Open the next end before letting go of this one, so clients always find the pipe.
            let next = loop {
                match rbw::windows::serve(false) {
                    Ok(next) => break next,
                    Err(e) => {
                        log::warn!("failed to open the next pipe: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(
                            20,
                        ))
                        .await;
                    }
                }
            };
            let this = std::mem::replace(&mut server, next);
            match connected {
                Ok(()) => return Some((Ok(this), server)),
                Err(e) => log::debug!("a client left early: {e}"),
            }
        }
    })))
}

#[cfg(unix)]
pub fn listen() -> anyhow::Result<Conns> {
    let path = rbw::dirs::socket_file();
    // if the socket already doesn't exist, that's fine
    let _ = std::fs::remove_file(&path);
    let sock = tokio::net::UnixListener::bind(&path)
        .context("failed to listen on socket")?;
    log::debug!("listening on socket {}", path.to_string_lossy());
    Ok(Box::pin(tokio_stream::wrappers::UnixListenerStream::new(sock)))
}
