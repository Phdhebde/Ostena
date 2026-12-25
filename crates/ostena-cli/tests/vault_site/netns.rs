//! A network namespace, joined to this host by one link: the scope control
//! refuses the addresses of this host as targets.

use std::path::Path;
use std::process::{Child, Command, Stdio};

/// A network namespace with one interface, joined to this host: the scope
/// control refuses the addresses of the host itself as targets.
pub(crate) struct Namespace {
    pub(crate) name: String,
    /// The three first bytes of its network: this host is `.1`, the
    /// namespace `.2` and `.3`.
    pub(crate) net: String,
    /// What runs in it, killed at the end.
    pub(crate) processes: Vec<Child>,
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Namespace {
    /// `None` without root or `ip netns`. `prefix`: two bytes, and one
    /// letter of its own for each test.
    pub(crate) fn new(prefix: &str, letter: char) -> Option<Self> {
        let pid = std::process::id();
        let name = format!("ov{letter}{pid}");
        if !ip(&["netns", "add", &name]) {
            return None;
        }
        let this = Self {
            net: format!("{prefix}.{}", pid % 250),
            name,
            processes: Vec::new(),
        };
        let (here, there) = (format!("o{letter}h{pid}"), format!("o{letter}t{pid}"));
        let (one, two) = (format!("{}.1/24", this.net), format!("{}.2/24", this.net));
        let three = format!("{}.3/24", this.net);
        let link = ["link", "add", &here, "type", "veth", "peer", "name", &there];
        let done = ip(&[&link[..], &["netns", &this.name]].concat())
            && ip(&["addr", "add", &one, "dev", &here])
            && ip(&["link", "set", &here, "up"])
            && ip(&["-n", &this.name, "addr", "add", &two, "dev", &there])
            && ip(&["-n", &this.name, "addr", "add", &three, "dev", &there])
            && ip(&["-n", &this.name, "link", "set", &there, "up"]);
        done.then_some(this)
    }

    /// `program` in the namespace, to complete and to spawn.
    pub(crate) fn command(&self, program: &Path) -> Command {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", &self.name]).arg(program);
        command
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        for child in &mut self.processes {
            let _ = child.kill();
            let _ = child.wait();
        }
        ip(&["netns", "del", &self.name]);
    }
}
