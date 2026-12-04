//! TCP protocol options (`<netinet/tcp.h>`).

pub use purelibc_core::net::{
    TCP_CORK, TCP_DEFER_ACCEPT, TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_MAXSEG, TCP_NODELAY,
};
