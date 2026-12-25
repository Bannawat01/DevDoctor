#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortOwner {
    pub pid: u32,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnershipResult {
    Owners(Vec<PortOwner>),
    PermissionDenied,
    Unsupported,
    Unavailable,
}

#[cfg(any(windows, test))]
const WINDOWS_ERROR_ACCESS_DENIED: u32 = 5;
#[cfg(windows)]
const WINDOWS_ERROR_INSUFFICIENT_BUFFER: u32 = 122;
#[cfg(windows)]
const WINDOWS_TCP_TABLE_QUERY_ATTEMPTS: usize = 3;

#[cfg(any(windows, test))]
fn windows_ownership_error(status: u32) -> OwnershipResult {
    if status == WINDOWS_ERROR_ACCESS_DENIED {
        OwnershipResult::PermissionDenied
    } else {
        OwnershipResult::Unavailable
    }
}

#[cfg(any(windows, test))]
fn tcp_table_rows_fit(
    header_bytes: usize,
    row_bytes: usize,
    count: usize,
    returned_bytes: usize,
    allocated_bytes: usize,
) -> bool {
    count
        .checked_mul(row_bytes)
        .and_then(|rows| header_bytes.checked_add(rows))
        .is_some_and(|required| required <= returned_bytes && required <= allocated_bytes)
}

#[cfg(any(windows, target_os = "linux", test))]
fn merge_ownership_results(v4: OwnershipResult, v6: OwnershipResult) -> OwnershipResult {
    match (v4, v6) {
        (OwnershipResult::Owners(mut a), OwnershipResult::Owners(b)) => {
            for owner in b {
                if !a.iter().any(|existing| existing.pid == owner.pid) {
                    a.push(owner);
                }
            }
            OwnershipResult::Owners(a)
        }
        (OwnershipResult::Owners(owners), other) | (other, OwnershipResult::Owners(owners)) => {
            if owners.is_empty() && other == OwnershipResult::PermissionDenied {
                OwnershipResult::PermissionDenied
            } else {
                OwnershipResult::Owners(owners)
            }
        }
        (OwnershipResult::PermissionDenied, _) | (_, OwnershipResult::PermissionDenied) => {
            OwnershipResult::PermissionDenied
        }
        (OwnershipResult::Unavailable, _) | (_, OwnershipResult::Unavailable) => {
            OwnershipResult::Unavailable
        }
        (OwnershipResult::Unsupported, OwnershipResult::Unsupported) => {
            OwnershipResult::Unsupported
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        OwnershipResult, PortOwner, merge_ownership_results, tcp_table_rows_fit,
        windows_ownership_error,
    };

    #[test]
    fn tcp_table_bounds_reject_truncated_and_overflowing_row_counts() {
        assert!(tcp_table_rows_fit(4, 24, 2, 52, 52));
        assert!(!tcp_table_rows_fit(4, 24, 2, 51, 52));
        assert!(!tcp_table_rows_fit(4, 24, 2, 52, 51));
        assert!(!tcp_table_rows_fit(
            4,
            usize::MAX,
            2,
            usize::MAX,
            usize::MAX
        ));
        assert!(!tcp_table_rows_fit(
            usize::MAX,
            1,
            1,
            usize::MAX,
            usize::MAX
        ));
    }

    #[test]
    fn windows_access_denied_is_reported_explicitly() {
        assert_eq!(
            windows_ownership_error(5),
            OwnershipResult::PermissionDenied
        );
        assert_eq!(windows_ownership_error(87), OwnershipResult::Unavailable);
    }

    #[test]
    fn merge_ownership_results_deduplicates_and_preserves_errors() {
        let p1 = PortOwner {
            pid: 100,
            process_name: Some("app".into()),
            executable_path: None,
        };
        let p2 = PortOwner {
            pid: 200,
            process_name: Some("svc".into()),
            executable_path: None,
        };
        assert_eq!(
            merge_ownership_results(
                OwnershipResult::Owners(vec![p1.clone()]),
                OwnershipResult::Owners(vec![p1.clone(), p2.clone()]),
            ),
            OwnershipResult::Owners(vec![p1.clone(), p2])
        );
        assert_eq!(
            merge_ownership_results(
                OwnershipResult::Owners(vec![]),
                OwnershipResult::PermissionDenied,
            ),
            OwnershipResult::PermissionDenied
        );
        assert_eq!(
            merge_ownership_results(
                OwnershipResult::Owners(vec![p1.clone()]),
                OwnershipResult::Unavailable,
            ),
            OwnershipResult::Owners(vec![p1])
        );
        assert_eq!(
            merge_ownership_results(
                OwnershipResult::Unavailable,
                OwnershipResult::PermissionDenied,
            ),
            OwnershipResult::PermissionDenied
        );
    }
}

#[cfg(windows)]
pub fn lookup_tcp_owners(port: u16) -> OwnershipResult {
    windows::lookup(port)
}

#[cfg(target_os = "linux")]
pub fn lookup_tcp_owners(port: u16) -> OwnershipResult {
    linux::lookup(port)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn lookup_tcp_owners(port: u16) -> OwnershipResult {
    let _ = port;
    OwnershipResult::Unsupported
}

#[cfg(windows)]
mod windows {
    use super::{OwnershipResult, PortOwner};
    use std::{mem::size_of, path::Path};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
            MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    };

    fn fetch_tcp_table(
        mut bytes: u32,
        mut query: impl FnMut(&mut [u32], &mut u32) -> u32,
    ) -> Result<(Vec<u32>, usize), u32> {
        for attempt in 0..super::WINDOWS_TCP_TABLE_QUERY_ATTEMPTS {
            let words = (bytes as usize).div_ceil(size_of::<u32>());
            let mut buffer = vec![0u32; words];
            let status = query(&mut buffer, &mut bytes);
            if status == 0 {
                return Ok((buffer, bytes as usize));
            }
            if status != super::WINDOWS_ERROR_INSUFFICIENT_BUFFER
                || attempt + 1 == super::WINDOWS_TCP_TABLE_QUERY_ATTEMPTS
            {
                return Err(status);
            }
        }
        unreachable!("the bounded TCP table query loop always returns")
    }

    pub fn lookup(port: u16) -> OwnershipResult {
        super::merge_ownership_results(lookup_v4(port), lookup_v6(port))
    }

    fn lookup_v4(port: u16) -> OwnershipResult {
        let mut bytes = 0u32;
        let status = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut bytes,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != super::WINDOWS_ERROR_INSUFFICIENT_BUFFER || bytes == 0 {
            return super::windows_ownership_error(status);
        }
        let (rows_buffer, returned_bytes) = match fetch_tcp_table(bytes, |buffer, bytes| unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                bytes,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }) {
            Ok(table) => table,
            Err(status) => return super::windows_ownership_error(status),
        };
        let table = rows_buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let count = unsafe { std::ptr::addr_of!((*table).dwNumEntries).read_unaligned() as usize };
        let header = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
        if !super::tcp_table_rows_fit(
            header,
            row_size,
            count,
            returned_bytes,
            rows_buffer.len() * size_of::<u32>(),
        ) {
            return OwnershipResult::Unavailable;
        }
        let first_row =
            unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_TCPROW_OWNER_PID>() };
        let rows = unsafe { std::slice::from_raw_parts(first_row, count) };
        let mut owners = Vec::new();
        for row in rows {
            if u16::from_be(row.dwLocalPort as u16) == port && row.dwState == 2 {
                let pid = row.dwOwningPid;
                let (process_name, executable_path) = process_details(pid);
                owners.push(PortOwner {
                    pid,
                    process_name,
                    executable_path,
                });
            }
        }
        OwnershipResult::Owners(owners)
    }

    fn lookup_v6(port: u16) -> OwnershipResult {
        let mut bytes = 0u32;
        let status = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut bytes,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != super::WINDOWS_ERROR_INSUFFICIENT_BUFFER || bytes == 0 {
            return super::windows_ownership_error(status);
        }
        let (rows_buffer, returned_bytes) = match fetch_tcp_table(bytes, |buffer, bytes| unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                bytes,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }) {
            Ok(table) => table,
            Err(status) => return super::windows_ownership_error(status),
        };
        let table = rows_buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        let count = unsafe { std::ptr::addr_of!((*table).dwNumEntries).read_unaligned() as usize };
        let header = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
        let row_size = size_of::<MIB_TCP6ROW_OWNER_PID>();
        if !super::tcp_table_rows_fit(
            header,
            row_size,
            count,
            returned_bytes,
            rows_buffer.len() * size_of::<u32>(),
        ) {
            return OwnershipResult::Unavailable;
        }
        let first_row =
            unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_TCP6ROW_OWNER_PID>() };
        let rows = unsafe { std::slice::from_raw_parts(first_row, count) };
        let mut owners = Vec::new();
        for row in rows {
            if u16::from_be(row.dwLocalPort as u16) == port && row.dwState == 2 {
                let pid = row.dwOwningPid;
                let (process_name, executable_path) = process_details(pid);
                owners.push(PortOwner {
                    pid,
                    process_name,
                    executable_path,
                });
            }
        }
        OwnershipResult::Owners(owners)
    }

    pub fn process_details(pid: u32) -> (Option<String>, Option<String>) {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return (None, None);
        }
        let mut buffer = vec![0u16; 32768];
        let mut length = buffer.len() as u32;
        let ok =
            unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) } != 0;
        unsafe { CloseHandle(handle) };
        if !ok {
            return (None, None);
        }
        let path = String::from_utf16_lossy(&buffer[..length as usize]);
        let name = Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string);
        (name, Some(path))
    }

    #[cfg(test)]
    mod tests {
        use super::fetch_tcp_table;
        use crate::port_ownership::{
            WINDOWS_ERROR_INSUFFICIENT_BUFFER, WINDOWS_TCP_TABLE_QUERY_ATTEMPTS,
        };

        #[test]
        fn retries_table_growth_with_a_fixed_attempt_limit() {
            let mut calls = 0;
            let result = fetch_tcp_table(4, |buffer, bytes| {
                calls += 1;
                if calls == 1 {
                    *bytes = 12;
                    WINDOWS_ERROR_INSUFFICIENT_BUFFER
                } else {
                    assert!(buffer.len() >= 3);
                    0
                }
            });
            assert!(result.is_ok());
            assert_eq!(calls, 2);
        }

        #[test]
        fn repeated_table_growth_stops_after_three_attempts() {
            let mut calls = 0;
            let result = fetch_tcp_table(4, |_, bytes| {
                calls += 1;
                *bytes = (*bytes).saturating_add(4);
                WINDOWS_ERROR_INSUFFICIENT_BUFFER
            });
            assert_eq!(result, Err(WINDOWS_ERROR_INSUFFICIENT_BUFFER));
            assert_eq!(calls, WINDOWS_TCP_TABLE_QUERY_ATTEMPTS);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{OwnershipResult, PortOwner};
    use std::fs;
    use std::path::Path;

    fn collect_listening_inodes(contents: &str, port: u16, inodes: &mut Vec<String>) {
        for line in contents.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            let Some(local) = fields.get(1).and_then(|addr| addr.rsplit_once(':')) else {
                continue;
            };
            let Ok(local_port) = u16::from_str_radix(local.1, 16) else {
                continue;
            };
            if local_port == port
                && fields.get(3) == Some(&"0A")
                && let Some(inode) = fields.get(9)
                && !inodes.iter().any(|existing| existing == *inode)
            {
                inodes.push((*inode).to_string());
            }
        }
    }

    pub fn lookup(port: u16) -> OwnershipResult {
        let mut inodes = Vec::new();
        let contents = match fs::read_to_string("/proc/net/tcp") {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                return OwnershipResult::PermissionDenied;
            }
            Err(_) => return OwnershipResult::Unavailable,
        };
        collect_listening_inodes(&contents, port, &mut inodes);

        if let Ok(contents6) = fs::read_to_string("/proc/net/tcp6") {
            collect_listening_inodes(&contents6, port, &mut inodes);
        }

        if inodes.is_empty() {
            return OwnershipResult::Owners(Vec::new());
        }
        let mut owners = Vec::new();
        let proc = match fs::read_dir("/proc") {
            Ok(proc) => proc,
            Err(_) => return OwnershipResult::PermissionDenied,
        };
        for entry in proc.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let target = target.to_string_lossy();
                if inodes
                    .iter()
                    .any(|inode| target == format!("socket:[{inode}]"))
                {
                    if !owners
                        .iter()
                        .any(|existing: &PortOwner| existing.pid == pid)
                    {
                        let path = fs::read_link(format!("/proc/{pid}/exe")).ok();
                        let executable_path = path.as_ref().map(|path| path.display().to_string());
                        let process_name = path
                            .as_deref()
                            .and_then(Path::file_name)
                            .and_then(|name| name.to_str())
                            .map(str::to_string);
                        owners.push(PortOwner {
                            pid,
                            process_name,
                            executable_path,
                        });
                    }
                    break;
                }
            }
        }
        OwnershipResult::Owners(owners)
    }
}
