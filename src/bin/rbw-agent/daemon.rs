use std::os::windows::process::CommandExt as _;

use anyhow::Context as _;

pub struct StartupAck;

impl StartupAck {
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    pub fn ack(self) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Windows cannot fork, so this starts a second, windowless copy and waits until it answers.
pub fn daemonize(no_daemonize: bool) -> anyhow::Result<Option<StartupAck>> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    if no_daemonize {
        return Ok(None);
    }
    if rbw::windows::connect().is_ok() {
        // the client treats this code as "already running"
        std::process::exit(23);
    }

    let log = |path| {
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
    };
    rbw::windows::keep_stdio_private();
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg("--no-daemonize")
        .stdin(std::process::Stdio::null())
        .stdout(log(rbw::dirs::agent_stdout_file())?)
        .stderr(log(rbw::dirs::agent_stderr_file())?)
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .context("failed to start the background agent")?;
    for _ in 0..1000 {
        if rbw::windows::connect().is_ok() {
            std::process::exit(0);
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the background agent stopped ({status}); see {}",
                rbw::dirs::agent_stderr_file().display()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let _ = child.kill();
    anyhow::bail!("the background agent did not answer")
}
