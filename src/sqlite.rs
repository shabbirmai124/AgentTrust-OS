//! Small synchronous SQLite adapter. Each statement owns its parameter storage.
use crate::{AppResult, DB_ERROR};
use std::ffi::{c_char, c_void, CStr, CString};
use std::ptr::null_mut;
type Ptr = *mut c_void;
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Ptr, flags: u32) -> Ptr;
    fn GetProcAddress(module: Ptr, name: *const c_char) -> *mut c_void;
}
#[cfg(windows)]
fn library() -> Ptr {
    static MODULE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MODULE.get_or_init(|| {
        let path: Vec<_> = "winsqlite3.dll\0".encode_utf16().collect();
        // SAFETY: restrict DLL lookup to System32 and keep the handle for process life.
        let p = unsafe { LoadLibraryExW(path.as_ptr(), null_mut(), 0x800) };
        assert!(!p.is_null(), "Windows SQLite is unavailable");
        p as usize
    }) as Ptr
}
macro_rules! bindings{
    ($(fn $name:ident($($k:ident:$t:ty),*) -> $r:ty;)+)=>{
        #[cfg(not(windows))]
        #[link(name="sqlite3")]
        extern "C" {$(fn $name($($k:$t),*)->$r;)+}
        $(
        #[cfg(windows)]
        unsafe fn $name($($k:$t),*) -> $r {
            type Func=unsafe extern "C" fn($($t),*)->$r;
            static F:std::sync::OnceLock<Func>=std::sync::OnceLock::new();
            let f=F.get_or_init(||{
                let addr=GetProcAddress(library(),concat!(stringify!($name),"\0").as_ptr().cast());
                assert!(!addr.is_null(),"missing SQLite symbol");
                // SAFETY: declaration matches the stable sqlite3 C API.
                std::mem::transmute::<Ptr,Func>(addr)
            });
            f($($k),*)
        })+
    }
}
bindings! {    fn sqlite3_open(name:*const c_char,out:*mut Ptr)->i32;
    fn sqlite3_close(db:Ptr)->i32;
    fn sqlite3_prepare_v2(db:Ptr,sql:*const c_char,n:i32,stmt:*mut Ptr,tail:*mut *const c_char)->i32;
    fn sqlite3_finalize(stmt:Ptr)->i32;
    fn sqlite3_bind_parameter_count(stmt:Ptr)->i32;
    fn sqlite3_bind_text(stmt:Ptr,pos:i32,val:*const c_char,n:i32,destructor:Ptr)->i32;
    fn sqlite3_step(stmt:Ptr)->i32;
    fn sqlite3_column_count(stmt:Ptr)->i32;
    fn sqlite3_column_text(stmt:Ptr,col:i32)->*const c_char;
    fn sqlite3_exec(db:Ptr,sql:*const c_char,callback:Ptr,arg:Ptr,err:*mut *mut c_char)->i32;
}
pub struct Sqlite(Ptr);
struct Statement(Ptr);
// SAFETY: connections are moved only between requests and never concurrently accessed.
// The gateway holds a mutex for the entire transaction.
unsafe impl Send for Sqlite {}
impl Drop for Statement {
    fn drop(&mut self) {
        unsafe {
            sqlite3_finalize(self.0);
        }
    }
}
impl Drop for Sqlite {
    fn drop(&mut self) {
        unsafe {
            sqlite3_close(self.0);
        }
    }
}
impl Sqlite {
    pub fn open(path: &str) -> AppResult<Self> {
        let name = CString::new(path).map_err(|_| DB_ERROR)?;
        let mut handle = null_mut();
        // SAFETY: SQLite returns a handle owned by this wrapper, including on failed open.
        let status = unsafe { sqlite3_open(name.as_ptr(), &mut handle) };
        let db = Self(handle);
        if status != 0 {
            return Err(DB_ERROR);
        }
        Ok(db)
    }
    pub fn script(&self, sql: &str) -> AppResult<()> {
        let s = CString::new(sql).map_err(|_| DB_ERROR)?;
        // SAFETY: Only constant migration text is used here. No callback or error buffer.
        if unsafe { sqlite3_exec(self.0, s.as_ptr(), null_mut(), null_mut(), null_mut()) } == 0 {
            Ok(())
        } else {
            Err(DB_ERROR)
        }
    }
    pub fn query(&self, sql: &str, args: &[&str]) -> AppResult<Vec<Vec<String>>> {
        let sql = CString::new(sql).map_err(|_| DB_ERROR)?;
        let params = args
            .iter()
            .map(|x| CString::new(*x).map_err(|_| DB_ERROR))
            .collect::<Result<Vec<_>, _>>()?;
        let mut handle = null_mut();
        // SAFETY: params outlive stmt (SQLITE_STATIC). Copy each column before stepping again.
        unsafe {
            if sqlite3_prepare_v2(self.0, sql.as_ptr(), -1, &mut handle, null_mut()) != 0
                || handle.is_null()
            {
                return Err(DB_ERROR);
            }
            let stmt = Statement(handle);
            if sqlite3_bind_parameter_count(stmt.0) != params.len() as i32 {
                return Err(DB_ERROR);
            }
            for (index, v) in params.iter().enumerate() {
                if sqlite3_bind_text(stmt.0, (index + 1) as i32, v.as_ptr(), -1, null_mut()) != 0 {
                    return Err(DB_ERROR);
                }
            }
            let mut rows = Vec::new();
            loop {
                match sqlite3_step(stmt.0) {
                    101 => return Ok(rows),
                    100 => {
                        let mut row = Vec::new();
                        for col in 0..sqlite3_column_count(stmt.0) {
                            let ptr = sqlite3_column_text(stmt.0, col);
                            if ptr.is_null() {
                                return Err(DB_ERROR);
                            }
                            row.push(
                                CStr::from_ptr(ptr)
                                    .to_str()
                                    .map_err(|_| DB_ERROR)?
                                    .to_owned(),
                            );
                        }
                        rows.push(row);
                    }
                    _ => return Err(DB_ERROR),
                }
            }
        }
    }
}
#[test]
fn json_and_bound_data() {
    let db = Sqlite::open(":memory:").unwrap();
    let rows = db
        .query("SELECT value FROM json_each($1)", &["[\"one\",\"two\"]"])
        .unwrap();
    assert_eq!(rows[1][0], "two");
}
