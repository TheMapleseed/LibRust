//! Kernel interfaces that POSIX exposes under `<sys/...>`.

pub mod auxv;
pub mod epoll;
pub mod eventfd;
pub mod file;
pub mod inotify;
pub mod ioctl;
pub mod mman;
pub mod prctl;
pub mod random;
pub mod resource;
pub mod select;
pub mod sendfile;
pub mod signalfd;
pub mod socket;
pub mod stat;
pub mod statfs;
pub mod statvfs;
pub mod timerfd;
pub mod uio;
pub mod un;
pub mod utsname;
pub mod wait;
