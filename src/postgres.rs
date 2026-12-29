//! Synchronous libpq. This backend fails closed on connection or transaction failure.
use crate::{AppResult, DB_ERROR};
use std::ffi::{c_char, c_void, CStr, CString};
use std::ptr::null;
type Ptr = *mut c_void;

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{os::windows::ffi::OsStrExt, path::Path, sync::OnceLock};
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(name: *const u16, file: Ptr, flags: u32) -> Ptr;
        fn GetProcAddress(module: Ptr, name: *const c_char) -> Ptr;
    }
    static DLL: OnceLock<usize> = OnceLock::new();
    pub fn load() -> AppResult<()> {
        if DLL.get().is_some() {
            return Ok(());
        }
        let p = std::env::var_os("AT_LIBPQ_PATH")
            .ok_or((503, "set AT_LIBPQ_PATH to absolute libpq.dll"))?;
        let path = Path::new(&p);
        if !path.is_absolute() || !path.is_file() {
            return Err(DB_ERROR);
        }
        let name: Vec<_> = p.encode_wide().chain(Some(0)).collect();
        // Restrict dependent DLL resolution to the libpq directory and system directories.
        let dll = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0x100 | 0x800) };
        if dll.is_null() {
            return Err(DB_ERROR);
        }
        let _ = DLL.set(dll as usize);
        Ok(())
    }
    pub unsafe fn symbol(name: &[u8]) -> AppResult<Ptr> {
        let module = *DLL.get().ok_or(DB_ERROR)? as Ptr;
        let p = GetProcAddress(module, name.as_ptr().cast());
        if p.is_null() {
            Err(DB_ERROR)
        } else {
            Ok(p)
        }
    }
}

macro_rules! functions{
    ($(fn $name:ident($($k:ident:$t:ty),*) -> $r:ty;)+)=>{
        #[cfg(not(windows))]
        #[link(name="pq")]
        extern "C" {$(fn $name($($k:$t),*)->$r;)+}
        #[cfg(windows)]
        $(#[allow(non_snake_case,clippy::too_many_arguments)] unsafe fn $name($($k:$t),*) -> $r {
            type F=unsafe extern "C" fn($($t),*)->$r;
            static SYMBOL:std::sync::OnceLock<F>=std::sync::OnceLock::new();
            // Symbols were checked before creating the connection.
            let f=SYMBOL.get_or_init(||std::mem::transmute::<Ptr,F>(windows::symbol(concat!(stringify!($name),"\0").as_bytes()).expect("verified libpq symbol")));
            f($($k),*)
        })+
        #[cfg(windows)]
        fn init()->AppResult<()>{
            windows::load()?;
            $(unsafe{windows::symbol(concat!(stringify!($name),"\0").as_bytes())?;})+
            Ok(())
        }
    }
}
functions! {
    fn PQconnectdbParams(keys:*const *const c_char,values:*const *const c_char,expand:i32)->Ptr;
    fn PQstatus(c:Ptr)->i32;
    fn PQfinish(c:Ptr)->();
    fn PQsslInUse(c:Ptr)->i32;
    fn PQexecParams(c:Ptr,command:*const c_char,count:i32,types:*const u32,values:*const *const c_char,lengths:*const i32,formats:*const i32,format:i32)->Ptr;
    fn PQresultStatus(p:Ptr)->i32;
    fn PQntuples(p:Ptr)->i32;
    fn PQnfields(p:Ptr)->i32;
    fn PQgetisnull(p:Ptr,row:i32,col:i32)->i32;
    fn PQgetvalue(p:Ptr,row:i32,col:i32)->*const c_char;
    fn PQclear(p:Ptr)->();
}
pub struct Pg(Ptr);
struct Rows(Ptr);
// Connections are exclusively accessed under the gateway lock.
unsafe impl Send for Pg {}
impl Drop for Pg {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { PQfinish(self.0) }
        }
    }
}
impl Drop for Rows {
    fn drop(&mut self) {
        unsafe { PQclear(self.0) }
    }
}
impl Pg {
    pub fn connect(dsn: &str, production: bool) -> AppResult<Self> {
        #[cfg(windows)]
        init()?;
        let mut params = vec![
            ("dbname", dsn),
            ("connect_timeout", "5"),
            ("application_name", "agenttrust"),
            ("client_encoding", "UTF8"),
        ];
        if production {
            params.extend([("sslmode", "verify-full"), ("gssencmode", "disable")]);
        }
        let keys = params
            .iter()
            .map(|(k, _)| CString::new(*k).map_err(|_| DB_ERROR))
            .collect::<Result<Vec<_>, _>>()?;
        let values = params
            .iter()
            .map(|(_, v)| CString::new(*v).map_err(|_| DB_ERROR))
            .collect::<Result<Vec<_>, _>>()?;
        let ks: Vec<_> = keys
            .iter()
            .map(|s| s.as_ptr())
            .chain(Some(null()))
            .collect();
        let vs: Vec<_> = values
            .iter()
            .map(|s| s.as_ptr())
            .chain(Some(null()))
            .collect();
        // expand_dbname parses a URI/connection string, then applies the later options.
        let db = Self(unsafe { PQconnectdbParams(ks.as_ptr(), vs.as_ptr(), 1) });
        if db.0.is_null() || unsafe { PQstatus(db.0) } != 0 {
            return Err(DB_ERROR);
        }
        if production && unsafe { PQsslInUse(db.0) } != 1 {
            return Err((503, "verified PostgreSQL TLS required"));
        }
        db.query("SET search_path = pg_catalog, public, pg_temp", &[])?;
        db.query("SET statement_timeout = '10s'", &[])?;
        db.query("SET lock_timeout = '5s'", &[])?;
        db.query("SET idle_in_transaction_session_timeout = '30s'", &[])?;
        // Reject owners, superusers, RLS bypass and principals able to assume privileged roles.
        let check = db.query(
            r#"SELECT 1 WHERE
               NOT EXISTS (
                   SELECT 1 FROM pg_roles r
                   WHERE (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole)
                     AND pg_has_role(current_user, r.oid, 'MEMBER')
               )
               AND (
                   SELECT count(*) FROM pg_class c
                   WHERE c.relnamespace = 'public'::regnamespace
                     AND c.relname IN ('accounts', 'identities', 'ledger', 'queue')
                     AND c.relkind = 'r'
                     AND c.relrowsecurity AND c.relforcerowsecurity
                     AND NOT pg_has_role(current_user, c.relowner, 'MEMBER')
                     AND (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) = 2
                     AND (
                         SELECT count(*) FROM pg_policy p
                         WHERE p.polrelid = c.oid AND p.polcmd = '*'
                           AND p.polroles = ARRAY['agenttrust_app'::regrole::oid]
                           AND p.polqual IS NOT NULL AND p.polwithcheck IS NOT NULL
                           AND ((p.polname = 'isolation' AND p.polpermissive)
                             OR (p.polname = 'tenant_fence' AND NOT p.polpermissive))
                     ) = 2
               ) = 4
               AND NOT has_table_privilege(current_user, 'public.ledger', 'UPDATE,DELETE,TRUNCATE')
               AND NOT has_schema_privilege(current_user, 'public', 'CREATE')"#,
            &[],
        )?;
        if check.len() != 1 {
            return Err((503, "unsafe PostgreSQL runtime privileges or migration"));
        }
        Ok(db)
    }
    pub fn query(&self, sql: &str, args: &[&str]) -> AppResult<Vec<Vec<String>>> {
        let command = CString::new(sql).map_err(|_| DB_ERROR)?;
        let values = args
            .iter()
            .map(|s| CString::new(*s).map_err(|_| DB_ERROR))
            .collect::<Result<Vec<_>, _>>()?;
        let ptrs: Vec<_> = values.iter().map(|v| v.as_ptr()).collect();
        // Param buffers live through this call. Result data is copied before PQclear.
        unsafe {
            let p = PQexecParams(
                self.0,
                command.as_ptr(),
                ptrs.len() as i32,
                null(),
                ptrs.as_ptr(),
                null(),
                null(),
                0,
            );
            if p.is_null() {
                return Err(DB_ERROR);
            }
            let rows = Rows(p);
            if !matches!(PQresultStatus(rows.0), 1 | 2) {
                return Err(DB_ERROR);
            }
            let mut out = Vec::new();
            for i in 0..PQntuples(p) {
                let mut row = Vec::new();
                for j in 0..PQnfields(p) {
                    let v = PQgetvalue(p, i, j);
                    if v.is_null() || PQgetisnull(p, i, j) != 0 {
                        return Err(DB_ERROR);
                    }
                    row.push(CStr::from_ptr(v).to_str().map_err(|_| DB_ERROR)?.to_owned());
                }
                out.push(row);
            }
            Ok(out)
        }
    }
}
