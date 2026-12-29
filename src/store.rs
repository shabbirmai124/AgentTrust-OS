use crate::{sqlite::Sqlite, AppResult, DB_ERROR};
pub struct Store {
    pub json: Sqlite,
    #[cfg(feature = "postgres")]
    pg: Option<crate::postgres::Pg>,
}
impl Store {
    pub fn open(path: &str, dsn: Option<&str>) -> AppResult<Self> {
        Self::open_profile(path, dsn, false)
    }
    pub fn open_profile(path: &str, dsn: Option<&str>, _production: bool) -> AppResult<Self> {
        if dsn.is_some_and(str::is_empty) {
            return Err(DB_ERROR);
        }
        #[cfg(not(feature = "postgres"))]
        if dsn.is_some() {
            return Err((503, "rebuild with --features postgres"));
        }
        let json = Sqlite::open(if dsn.is_some() { ":memory:" } else { path })?;
        json.query("SELECT key FROM json_each('{}')", &[])?;
        if dsn.is_none() {
            json.script("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=2500; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
            json.script(include_str!("../db/schema.sql"))?;
        }
        Ok(Self {
            json,
            #[cfg(feature = "postgres")]
            pg: dsn
                .map(|url| crate::postgres::Pg::connect(url, _production))
                .transpose()?,
        })
    }
    pub fn q(&self, sql: &str, params: &[&str]) -> AppResult<Vec<Vec<String>>> {
        #[cfg(feature = "postgres")]
        if let Some(pg) = &self.pg {
            return pg.query(sql, params);
        }
        self.json.query(&sql.replace('$', "?"), params)
    }
    pub fn ready(&self) -> AppResult<()> {
        self.q("SELECT 1", &[])?;
        Ok(())
    }
    pub fn row(&self, sql: &str, params: &[&str]) -> AppResult<Option<Vec<String>>> {
        Ok(self.q(sql, params)?.into_iter().next())
    }
    fn begin(&self) -> AppResult<()> {
        #[cfg(feature = "postgres")]
        if self.pg.is_some() {
            self.q("BEGIN", &[])?;
            return Ok(());
        }
        self.q("BEGIN IMMEDIATE", &[])?;
        Ok(())
    }
    pub fn transaction<T>(
        &self,
        _tenant: &str,
        run: impl FnOnce() -> AppResult<T>,
    ) -> AppResult<T> {
        self.begin()?;
        let result = (|| {
            #[cfg(feature = "postgres")]
            if self.pg.is_some() {
                self.q("SELECT set_config('app.tenant',$1,true)", &[_tenant])?;
                self.q(
                    "SELECT tenant FROM accounts WHERE tenant=$1 FOR UPDATE",
                    &[_tenant],
                )?;
            }
            let out = run()?;
            self.q("COMMIT", &[])?;
            Ok(out)
        })();
        if result.is_err() {
            self.q("ROLLBACK", &[])?;
        }
        result
    }
}
