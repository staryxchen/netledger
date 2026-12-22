#![warn(clippy::borrow_as_ptr)]
#![cfg_attr(
    not(test),
    warn(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::unwrap_used,
        clippy::panic,
    )
)]

#[cfg(test)]
pub(crate) mod bpf_account;
#[cfg(feature = "ebpf")]
pub mod bpf_attach;
pub mod caps;
pub mod cgroup;
pub mod check;
pub mod cli;
pub mod clock;
pub mod collect;
pub mod config;
#[cfg(feature = "ebpf")]
pub mod ebpf_embed;
pub mod init;
pub mod ledger;
pub mod live;
pub mod report;
pub mod sampler;
pub(crate) mod signal_fd;
pub mod source;
#[cfg(test)]
pub(crate) mod test_support;
pub mod units;
