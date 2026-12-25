//! The pseudo-terminal of an SSH channel.

use pty_process::{Pts, Pty, Size};
use russh::Pty as Mode;
use rustix::termios::{
    ControlModes, InputModes, LocalModes, OptionalActions, OutputModes, SpecialCodeIndex, Winsize,
    tcgetattr, tcsetattr, tcsetwinsize,
};
use std::io;
use std::os::fd::{AsFd, OwnedFd};

/// What `pty-req` asked for.
pub(super) struct Request {
    pub(super) term: String,
    pub(super) size: (u32, u32),
    pub(super) modes: Vec<(Mode, u32)>,
}

fn winsize((cols, rows): (u32, u32)) -> Winsize {
    let small = |n: u32| u16::try_from(n).unwrap_or(u16::MAX);
    Winsize {
        ws_row: small(rows),
        ws_col: small(cols),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// Opens a terminal: its two ends, a handle for later sizes, and its path.
pub(super) fn open(request: &Request) -> io::Result<(Pty, Pts, OwnedFd, String)> {
    let (pty, pts) = pty_process::open().map_err(io::Error::other)?;
    let size = winsize(request.size);
    pty.resize(Size::new(size.ws_row, size.ws_col))
        .map_err(io::Error::other)?;
    let control = pty.as_fd().try_clone_to_owned()?;
    // On Linux the settings of the terminal are reached from this end too.
    apply(&control, &request.modes)?;
    let name = rustix::pty::ptsname(&control, Vec::new())?;
    Ok((pty, pts, control, name.to_string_lossy().into_owned()))
}

pub(super) fn resize(control: &OwnedFd, size: (u32, u32)) {
    let _ = tcsetwinsize(control, winsize(size));
}

/// Sets the modes that the client asked for.
fn apply(control: &OwnedFd, modes: &[(Mode, u32)]) -> io::Result<()> {
    let mut t = tcgetattr(control)?;
    for (mode, value) in modes {
        let on = *value != 0;
        let code = match mode {
            Mode::VINTR => Some(SpecialCodeIndex::VINTR),
            Mode::VQUIT => Some(SpecialCodeIndex::VQUIT),
            Mode::VERASE => Some(SpecialCodeIndex::VERASE),
            Mode::VKILL => Some(SpecialCodeIndex::VKILL),
            Mode::VEOF => Some(SpecialCodeIndex::VEOF),
            Mode::VEOL => Some(SpecialCodeIndex::VEOL),
            Mode::VEOL2 => Some(SpecialCodeIndex::VEOL2),
            Mode::VSTART => Some(SpecialCodeIndex::VSTART),
            Mode::VSTOP => Some(SpecialCodeIndex::VSTOP),
            Mode::VSUSP => Some(SpecialCodeIndex::VSUSP),
            Mode::VREPRINT => Some(SpecialCodeIndex::VREPRINT),
            Mode::VWERASE => Some(SpecialCodeIndex::VWERASE),
            Mode::VLNEXT => Some(SpecialCodeIndex::VLNEXT),
            Mode::VDISCARD => Some(SpecialCodeIndex::VDISCARD),
            _ => None,
        };
        if let (Some(code), Ok(value)) = (code, u8::try_from(*value)) {
            // 255 is "none" on the wire and 0 on Linux.
            t.special_codes[code] = if value == 255 { 0 } else { value };
        }
        match mode {
            Mode::IGNPAR => t.input_modes.set(InputModes::IGNPAR, on),
            Mode::PARMRK => t.input_modes.set(InputModes::PARMRK, on),
            Mode::INPCK => t.input_modes.set(InputModes::INPCK, on),
            Mode::ISTRIP => t.input_modes.set(InputModes::ISTRIP, on),
            Mode::INLCR => t.input_modes.set(InputModes::INLCR, on),
            Mode::IGNCR => t.input_modes.set(InputModes::IGNCR, on),
            Mode::ICRNL => t.input_modes.set(InputModes::ICRNL, on),
            Mode::IXON => t.input_modes.set(InputModes::IXON, on),
            Mode::IXANY => t.input_modes.set(InputModes::IXANY, on),
            Mode::IXOFF => t.input_modes.set(InputModes::IXOFF, on),
            Mode::IMAXBEL => t.input_modes.set(InputModes::IMAXBEL, on),
            Mode::IUTF8 => t.input_modes.set(InputModes::IUTF8, on),
            Mode::ISIG => t.local_modes.set(LocalModes::ISIG, on),
            Mode::ICANON => t.local_modes.set(LocalModes::ICANON, on),
            Mode::ECHO => t.local_modes.set(LocalModes::ECHO, on),
            Mode::ECHOE => t.local_modes.set(LocalModes::ECHOE, on),
            Mode::ECHOK => t.local_modes.set(LocalModes::ECHOK, on),
            Mode::ECHONL => t.local_modes.set(LocalModes::ECHONL, on),
            Mode::NOFLSH => t.local_modes.set(LocalModes::NOFLSH, on),
            Mode::TOSTOP => t.local_modes.set(LocalModes::TOSTOP, on),
            Mode::IEXTEN => t.local_modes.set(LocalModes::IEXTEN, on),
            Mode::ECHOCTL => t.local_modes.set(LocalModes::ECHOCTL, on),
            Mode::ECHOKE => t.local_modes.set(LocalModes::ECHOKE, on),
            Mode::OPOST => t.output_modes.set(OutputModes::OPOST, on),
            Mode::ONLCR => t.output_modes.set(OutputModes::ONLCR, on),
            Mode::OCRNL => t.output_modes.set(OutputModes::OCRNL, on),
            Mode::ONOCR => t.output_modes.set(OutputModes::ONOCR, on),
            Mode::ONLRET => t.output_modes.set(OutputModes::ONLRET, on),
            Mode::PARENB => t.control_modes.set(ControlModes::PARENB, on),
            Mode::PARODD => t.control_modes.set(ControlModes::PARODD, on),
            _ => {}
        }
    }
    tcsetattr(control, OptionalActions::Now, &t)?;
    Ok(())
}
