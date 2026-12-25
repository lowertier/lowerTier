use libc::{c_int, ifreq, in6_ifreq};
use nix::{ioctl_read, ioctl_read_bad, ioctl_write_ptr, ioctl_write_ptr_bad};

ioctl_read_bad!(siocgifflags, 0x8913, ifreq);
ioctl_write_ptr_bad!(siocsifflags, 0x8914, ifreq);
ioctl_read_bad!(siocgifaddr, 0x8915, ifreq);
ioctl_write_ptr_bad!(siocsifaddr, 0x8916, ifreq);
ioctl_write_ptr_bad!(siocsifaddr_in6, 0x8916, in6_ifreq);
ioctl_write_ptr_bad!(siocdifaddr, 0x8936, ifreq);
ioctl_write_ptr_bad!(siocdifaddr_in6, 0x8936, in6_ifreq);
ioctl_read_bad!(siocgifdstaddr, 0x8917, ifreq);
ioctl_write_ptr_bad!(siocsifdstaddr, 0x8918, ifreq);
ioctl_read_bad!(siocgifbrdaddr, 0x8919, ifreq);
ioctl_write_ptr_bad!(siocsifbrdaddr, 0x891a, ifreq);
ioctl_read_bad!(siocgifnetmask, 0x891b, ifreq);
ioctl_write_ptr_bad!(siocsifnetmask, 0x891c, ifreq);
ioctl_write_ptr_bad!(siocsifnetmask_in6, 0x891c, in6_ifreq);
ioctl_read_bad!(siocgifmtu, 0x8921, ifreq);
ioctl_write_ptr_bad!(siocsifmtu, 0x8922, ifreq);
ioctl_write_ptr_bad!(siocsifname, 0x8923, ifreq);

ioctl_read_bad!(siocgifhwaddr, 0x8927, ifreq);
ioctl_write_ptr_bad!(siocsifhwaddr, 0x8924, ifreq);
ioctl_read_bad!(tx_queue_len, 0x8942, ifreq);
ioctl_write_ptr_bad!(change_tx_queue_len, 0x8943, ifreq);
ioctl_read_bad!(siocethtool, SIOCETHTOOL, ifreq);

pub(crate) const SIOCETHTOOL: libc::c_uint = 0x8946;
pub(crate) const ETHTOOL_GRXCSUM: u32 = 0x0000_0014;
pub(crate) const ETHTOOL_SRXCSUM: u32 = 0x0000_0015;
pub(crate) const ETHTOOL_GTXCSUM: u32 = 0x0000_0016;
pub(crate) const ETHTOOL_STXCSUM: u32 = 0x0000_0017;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct EthtoolValue {
    pub(crate) cmd: u32,
    pub(crate) data: u32,
}

ioctl_read!(tungetiff, b'T', 210, c_int);

ioctl_write_ptr!(tunsetiff, b'T', 202, c_int);
ioctl_write_ptr!(tunsetpersist, b'T', 203, c_int);
ioctl_write_ptr!(tunsetowner, b'T', 204, c_int);
ioctl_write_ptr!(tunsetgroup, b'T', 206, c_int);
ioctl_write_ptr!(tunsetoffload, b'T', 208, c_int);
ioctl_write_ptr!(tunsetvnethdrsz, b'T', 216, c_int);
