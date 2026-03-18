use anyhow::{bail, Result};

pub fn run() -> Result<()> {
    bail!(
        "transparent mode is not implemented in this build; it requires an OS-specific raw redirection engine such as TUN/tap, pf divert, or Linux tproxy with original-destination recovery"
    )
}