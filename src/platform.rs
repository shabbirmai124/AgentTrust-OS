//! Minimal bindings to the operating system's RNG and SHA-256 implementation.
//! Keys are random 256-bit secrets. These digests are not for human passwords.
use std::fmt::Write;

#[cfg(windows)]
mod native {
    use std::ffi::c_void;
    type Handle = *mut c_void;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(alg: Handle, out: *mut u8, count: u32, flags: u32) -> i32;
        fn BCryptOpenAlgorithmProvider(
            alg: *mut Handle,
            name: *const u16,
            provider: *const u16,
            flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(alg: Handle, flags: u32) -> i32;
        fn BCryptHash(
            alg: Handle,
            key: *const u8,
            key_len: u32,
            input: *const u8,
            len: u32,
            out: *mut u8,
            size: u32,
        ) -> i32;
    }
    pub fn random(out: &mut [u8; 32]) {
        // SAFETY: a null provider with SYSTEM_PREFERRED_RNG, exact output size.
        assert_eq!(
            unsafe { BCryptGenRandom(std::ptr::null_mut(), out.as_mut_ptr(), 32, 2) },
            0
        );
    }
    pub fn hash(data: &[u8], out: &mut [u8; 32]) {
        let mut alg = std::ptr::null_mut();
        let algorithm: Vec<_> = "SHA256\0".encode_utf16().collect();
        let len = u32::try_from(data.len()).expect("bounded input");
        // SAFETY: UTF-16 name and buffers live through each synchronous CNG call.
        unsafe {
            assert_eq!(
                BCryptOpenAlgorithmProvider(&mut alg, algorithm.as_ptr(), std::ptr::null(), 0),
                0
            );
            let status = BCryptHash(
                alg,
                std::ptr::null(),
                0,
                data.as_ptr(),
                len,
                out.as_mut_ptr(),
                32,
            );
            BCryptCloseAlgorithmProvider(alg, 0);
            assert_eq!(status, 0);
        }
    }
}
#[cfg(not(windows))]
mod native {
    use std::io::Read;
    #[link(name = "crypto")]
    extern "C" {
        fn SHA256(data: *const u8, len: usize, out: *mut u8) -> *mut u8;
    }
    pub fn random(out: &mut [u8; 32]) {
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(out))
            .expect("OS randomness unavailable");
    }
    pub fn hash(data: &[u8], out: &mut [u8; 32]) {
        // SAFETY: OpenSSL SHA256 writes exactly 32 bytes into the provided array.
        assert!(!unsafe { SHA256(data.as_ptr(), data.len(), out.as_mut_ptr()) }.is_null());
    }
}
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}
pub fn digest(s: &str) -> String {
    let mut bytes = [0; 32];
    native::hash(s.as_bytes(), &mut bytes);
    hex(&bytes)
}
pub fn random() -> String {
    let mut bytes = [0; 32];
    native::random(&mut bytes);
    hex(&bytes)
}
#[test]
fn known_digest() {
    assert_eq!(
        digest("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_ne!(random(), random());
}
