/*************************************************************************
 *
 * Copyright (C) 2018-2025 Ruilin Peng (Nick) <pymumu@gmail.com>.
 *
 * smartdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * smartdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

use rusqlite::{Connection, OpenFlags};
use smartdns_ui::db::{ClientData, DomainData, DB};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const OLD_SCHEMA: [&str; 11] = [
    "CREATE TABLE IF NOT EXISTS domain (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp BIGINT NOT NULL,
                domain TEXT NOT NULL,
                domain_type INTEGER NOT NULL,
                client TEXT NOT NULL,
                domain_group TEXT NOT NULL,
                reply_code INTEGER NOT NULL,
                query_time INTEGER NOT NULL,
                ping_time REAL NOT NULL,
                is_blocked INTEGER DEFAULT 0,
                is_cached INTEGER DEFAULT 0
            )",
    "CREATE INDEX IF NOT EXISTS idx_domain_timestamp ON domain (timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_domain_client ON domain (client)",
    "CREATE TABLE IF NOT EXISTS domain_hourly_count (
                timestamp BIGINT PRIMARY KEY,
                count INTEGER DEFAULT 0
            );",
    "CREATE TABLE IF NOT EXISTS domain_daily_count (
                timestamp BIGINT PRIMARY KEY,
                count INTEGER DEFAULT 0
            );",
    "CREATE TABLE IF NOT EXISTS top_domain_list (
                domain TEXT PRIMARY KEY,
                count INTEGER DEFAULT 0,
                timestamp_start BIGINT DEFAULT 0,
                timestamp_end BIGINT DEFAULT 0
            );",
    "CREATE TABLE IF NOT EXISTS top_client_list (
                client TEXT PRIMARY KEY,
                count INTEGER DEFAULT 0,
                timestamp_start BIGINT DEFAULT 0,
                timestamp_end BIGINT DEFAULT 0
            );",
    "
        CREATE TABLE IF NOT EXISTS client (
            id INTEGER PRIMARY KEY,
            client_ip TEXT NOT NULL,
            mac TEXT NOT NULL,
            hostname TEXT NOT NULL,
            last_query_timestamp BIGINT NOT NULL,
            UNIQUE(client_ip, mac)
        )",
    "CREATE INDEX IF NOT EXISTS idx_client_last_query_timestamp ON client (last_query_timestamp)",
    "CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )",
    "CREATE TABLE IF NOT EXISTS status_data (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )",
];

const PASSWORD: &str = "smartdns-ui.password";
const SECRET: &str = "pbkdf2$secret-marker-0123456789";

/// The database as the code before the split created and used it.
fn old_open(path: &Path) -> Connection {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
    )
    .unwrap();
    let has_schema: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'schema_version')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    if !has_schema {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY
            )",
            [],
        )
        .unwrap();
        for sql in OLD_SCHEMA {
            conn.execute(sql, []).unwrap();
        }
        conn.execute("INSERT INTO schema_version (version) VALUES (?)", [10000])
            .unwrap();
    }
    conn.execute("PRAGMA synchronous = OFF", []).unwrap();
    conn.execute("PRAGMA page_size  = 4096", []).unwrap();
    conn.execute("PRAGMA cache_size = -8192", []).unwrap();
    conn.execute("PRAGMA temp_store = MEMORY", []).unwrap();
    let auto_vacuum: i32 = conn
        .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
        .unwrap();
    if auto_vacuum != 2 {
        conn.execute("PRAGMA auto_vacuum = INCREMENTAL", [])
            .unwrap();
        conn.execute("VACUUM", []).unwrap();
    }
    conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .unwrap();
    conn.query_row("PRAGMA wal_autocheckpoint = 1000", [], |_| Ok(()))
        .unwrap();
    conn
}

/// An old single file with a password, a few settings, query logs and clients.
fn make_old_file(path: &Path) {
    let conn = old_open(path);
    conn.execute(
        "INSERT OR REPLACE INTO config (key, value) VALUES (?1, ?2)",
        [PASSWORD, SECRET],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO config (key, value) VALUES ('log-level', 'debug')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO status_data (key, value) VALUES ('total_request', '7')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO client (client_ip, mac, hostname, last_query_timestamp) VALUES ('192.168.1.2', 'aa', 'host', 1)",
        [],
    )
    .unwrap();
    for i in 0..20 {
        conn.execute(
            "INSERT INTO domain (timestamp, domain, domain_type, client, domain_group, reply_code, query_time, ping_time)
             VALUES (?1, 'example.com', 1, '192.168.1.2', 'default', 0, 1, 1.0)",
            [i],
        )
        .unwrap();
    }
}

fn schema_of(path: &Path) -> Vec<(String, String, String)> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut stmt = conn
        .prepare("SELECT type, name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name")
        .unwrap();
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap();
    rows.map(|row| row.unwrap()).collect()
}

fn count(path: &Path, table: &str) -> i64 {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn open_db(settings: &Path, log: &Path) -> DB {
    let db = DB::new();
    db.open(settings.to_str().unwrap(), log.to_str().unwrap())
        .unwrap();
    db
}

/// All the bytes a file and its sidecars hold.
fn raw_bytes(path: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    for suffix in ["", "-wal", "-journal"] {
        let name = format!("{}{}", path.display(), suffix);
        bytes.extend(std::fs::read(name).unwrap_or_default());
    }
    bytes
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

fn domain_data(name: &str) -> DomainData {
    DomainData {
        id: 0,
        timestamp: 1_700_000_000_000,
        domain: name.to_string(),
        domain_type: 1,
        client: "192.168.1.9".to_string(),
        domain_group: "default".to_string(),
        reply_code: 0,
        query_time: 1,
        ping_time: 1.0,
        is_blocked: false,
        is_cached: false,
    }
}

/// The settings file is complete and holds the settings, the log file holds the logs and no settings.
fn assert_split(dir: &Path) {
    let settings = dir.join("smartdns.db");
    let log = dir.join("smartdns-log.db");
    assert!(!dir.join("smartdns.db.new").exists());
    assert_eq!(count(&settings, "config"), 2);
    assert_eq!(count(&settings, "domain"), 0);
    assert_eq!(count(&settings, "client"), 0);
    assert_eq!(count(&settings, "status_data"), 0);
    assert_eq!(count(&log, "domain"), 20);
    assert_eq!(count(&log, "client"), 1);
    assert_eq!(count(&log, "status_data"), 1);
    assert_eq!(count(&log, "config"), 0);
    assert!(contains(&raw_bytes(&settings), SECRET));
    assert!(!contains(&raw_bytes(&log), SECRET));
}

#[test]
fn test_split_old_file_keeps_settings_and_logs() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    let log = dir.path().join("smartdns-log.db");
    make_old_file(&settings);

    let db = open_db(&settings, &log);
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some(SECRET));
    assert_eq!(db.get_domain_list_count(None), 20);
    assert_eq!(db.get_client_list_count(None), 1);
    db.set_config("new-key", "new-value").unwrap();
    db.insert_domain(&vec![domain_data("a.com")]).unwrap();
    db.close();

    assert_eq!(count(&settings, "config"), 3);
    assert_eq!(count(&settings, "domain"), 0);
    assert_eq!(count(&log, "domain"), 21);
    assert_eq!(count(&log, "config"), 0);
    assert!(contains(&raw_bytes(&settings), SECRET));
    assert!(!contains(&raw_bytes(&log), SECRET));
    assert_eq!(
        std::fs::metadata(&settings).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let conn = Connection::open(&settings).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    for file in [&settings, &log] {
        assert_eq!(count(file, "schema_version"), 1);
        let conn = Connection::open(file).unwrap();
        let version: i32 = conn
            .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 10000);
    }
    // the second start has nothing to split
    let db = open_db(&settings, &log);
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some(SECRET));
    assert_eq!(db.get_domain_list_count(None), 21);
}

#[test]
fn test_split_settings_file_has_the_schema_of_the_old_code() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.db");
    drop(old_open(&old));
    let settings = dir.path().join("smartdns.db");
    let log = dir.path().join("smartdns-log.db");
    make_old_file(&settings);
    open_db(&settings, &log).close();

    assert_eq!(schema_of(&settings), schema_of(&old));
    assert_eq!(schema_of(&log), schema_of(&old));
}

#[test]
fn test_split_settings_file_is_usable_by_the_old_code() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    let log = dir.path().join("smartdns-log.db");
    make_old_file(&settings);
    open_db(&settings, &log).close();

    {
        let conn = old_open(&settings);
        let password: String = conn
            .query_row(
                "SELECT value FROM config WHERE key = ?1",
                [PASSWORD],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(password, SECRET);
        conn.execute(
            "INSERT INTO domain (timestamp, domain, domain_type, client, domain_group, reply_code, query_time, ping_time)
             VALUES (1, 'old.com', 1, 'c', 'default', 0, 1, 1.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO config (key, value) VALUES ('from-old', '1')",
            [],
        )
        .unwrap();
    }

    // the old code left the file in WAL mode, the new code reads it and sets its modes again
    let db = open_db(&settings, &log);
    assert_eq!(db.get_config("from-old").unwrap().as_deref(), Some("1"));
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some(SECRET));
    db.close();
    let conn = Connection::open(&settings).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

#[test]
fn test_new_install_creates_both_files() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    let log = dir.path().join("smartdns-log.db");
    let db = open_db(&settings, &log);
    db.set_config("key", "value").unwrap();
    db.insert_domain(&vec![domain_data("a.com")]).unwrap();
    db.set_status_data("total_request", "1").unwrap();
    db.close();

    let old = dir.path().join("old.db");
    drop(old_open(&old));
    assert_eq!(schema_of(&settings), schema_of(&old));
    assert_eq!(count(&settings, "config"), 1);
    assert_eq!(count(&settings, "domain"), 0);
    assert_eq!(count(&settings, "status_data"), 0);
    assert_eq!(count(&log, "domain"), 1);
    assert_eq!(count(&log, "status_data"), 1);
    assert_eq!(count(&log, "config"), 0);
    assert_eq!(
        std::fs::metadata(&settings).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

fn old_file_in(dir: &Path) {
    make_old_file(&dir.join("smartdns.db"));
}

/// A finished split of the same old file, to take half-way states from.
fn finished_split() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    old_file_in(dir.path());
    open_db(
        &dir.path().join("smartdns.db"),
        &dir.path().join("smartdns-log.db"),
    )
    .close();
    dir
}

fn reopen_and_check(dir: &Path) {
    let db = open_db(&dir.join("smartdns.db"), &dir.join("smartdns-log.db"));
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some(SECRET));
    assert_eq!(db.get_domain_list_count(None), 20);
    db.close();
    assert_split(dir);
}

#[test]
fn test_split_interrupted_while_copying() {
    let done = finished_split();
    let dir = tempfile::tempdir().unwrap();
    old_file_in(dir.path());
    // a half written copy, and a hot journal of it
    std::fs::write(
        dir.path().join("smartdns.db.new"),
        b"SQLite format 3\0 half",
    )
    .unwrap();
    std::fs::write(dir.path().join("smartdns.db.new-journal"), b"junk").unwrap();
    reopen_and_check(dir.path());

    // a finished copy of an earlier run
    let dir = tempfile::tempdir().unwrap();
    old_file_in(dir.path());
    std::fs::copy(
        done.path().join("smartdns.db"),
        dir.path().join("smartdns.db.new"),
    )
    .unwrap();
    reopen_and_check(dir.path());
}

#[test]
fn test_split_interrupted_after_the_old_file_became_the_log() {
    let done = finished_split();
    let dir = tempfile::tempdir().unwrap();
    old_file_in(dir.path());
    std::fs::rename(
        dir.path().join("smartdns.db"),
        dir.path().join("smartdns-log.db"),
    )
    .unwrap();
    std::fs::copy(
        done.path().join("smartdns.db"),
        dir.path().join("smartdns.db.new"),
    )
    .unwrap();
    // the log file still has the settings
    assert_eq!(count(&dir.path().join("smartdns-log.db"), "config"), 2);
    reopen_and_check(dir.path());
}

#[test]
fn test_split_interrupted_after_the_settings_file_is_in_place() {
    let done = finished_split();
    let dir = tempfile::tempdir().unwrap();
    old_file_in(dir.path());
    std::fs::rename(
        dir.path().join("smartdns.db"),
        dir.path().join("smartdns-log.db"),
    )
    .unwrap();
    std::fs::copy(
        done.path().join("smartdns.db"),
        dir.path().join("smartdns.db"),
    )
    .unwrap();
    assert_eq!(count(&dir.path().join("smartdns-log.db"), "config"), 2);
    reopen_and_check(dir.path());
}

#[test]
fn test_old_file_in_the_log_directory_gives_its_settings_to_the_data_directory() {
    let data = tempfile::tempdir().unwrap();
    let log_dir = tempfile::tempdir().unwrap();
    make_old_file(&log_dir.path().join("smartdns.db"));
    let settings = data.path().join("smartdns.db");
    let log = log_dir.path().join("smartdns-log.db");

    let db = open_db(&settings, &log);
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some(SECRET));
    assert_eq!(db.get_domain_list_count(None), 20);
    db.close();
    assert!(!log_dir.path().join("smartdns.db").exists());
    assert_eq!(count(&settings, "config"), 2);
    assert_eq!(count(&settings, "domain"), 0);
    assert_eq!(count(&log, "domain"), 20);
    assert_eq!(count(&log, "config"), 0);
    assert!(contains(&raw_bytes(&settings), SECRET));
    assert!(!contains(&raw_bytes(&log), SECRET));
}

#[test]
fn test_log_directory_is_created_and_used() {
    let data = tempfile::tempdir().unwrap();
    let log = data.path().join("ram/logs/smartdns-log.db");
    let settings = data.path().join("smartdns.db");
    let db = open_db(&settings, &log);
    db.insert_domain(&vec![domain_data("a.com")]).unwrap();
    db.close();
    assert_eq!(count(&log, "domain"), 1);
    assert_eq!(count(&settings, "domain"), 0);
}

#[test]
fn test_log_in_ram_is_gone_after_a_reboot_and_settings_stay() {
    let data = tempfile::tempdir().unwrap();
    let ram = tempfile::tempdir().unwrap();
    let settings = data.path().join("smartdns.db");
    let log = ram.path().join("smartdns-log.db");
    let db = open_db(&settings, &log);
    db.set_config(PASSWORD, SECRET).unwrap();
    db.insert_domain(&vec![domain_data("a.com")]).unwrap();
    db.close();
    std::fs::remove_file(&log).unwrap();

    let db = open_db(&settings, &log);
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some(SECRET));
    assert_eq!(db.get_domain_list_count(None), 0);
}

#[test]
fn test_damaged_log_file_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    let log = dir.path().join("smartdns-log.db");
    open_db(&settings, &log).close();
    std::fs::write(&log, vec![0x55u8; 20000]).unwrap();

    let db = open_db(&settings, &log);
    assert!(!db.log_in_memory());
    db.insert_domain(&vec![domain_data("a.com")]).unwrap();
    assert_eq!(db.get_domain_list_count(None), 1);
    db.close();
    assert_eq!(count(&log, "domain"), 1);
}

#[test]
fn test_log_file_that_cannot_be_written_goes_to_memory() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    // the parent of the log file is a file: it can neither be created nor replaced
    std::fs::write(dir.path().join("not-a-dir"), b"x").unwrap();
    let log = dir.path().join("not-a-dir/smartdns-log.db");

    let db = open_db(&settings, &log);
    assert!(db.log_in_memory());
    db.set_config("key", "value").unwrap();
    db.insert_domain(&vec![domain_data("a.com"), domain_data("b.com")])
        .unwrap();
    db.insert_client(&vec![ClientData {
        id: 0,
        hostname: "h".to_string(),
        client_ip: "192.168.1.9".to_string(),
        mac: "aa".to_string(),
        last_query_timestamp: 1,
    }])
    .unwrap();
    // the readers see what the writer wrote, while another thread writes
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0..50 {
                db.insert_domain(&vec![domain_data(&format!("w{i}.com"))])
                    .unwrap();
            }
        });
        for _ in 0..50 {
            assert!(db.get_domain_list_count(None) >= 2);
        }
    });
    assert_eq!(db.get_domain_list_count(None), 52);
    assert_eq!(db.get_client_list_count(None), 1);
    assert_eq!(count(&settings, "config"), 1);
    assert_eq!(count(&settings, "domain"), 0);
}

#[test]
fn test_damaged_settings_file_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    std::fs::write(&settings, vec![0x55u8; 20000]).unwrap();
    let db = DB::new();
    let log = dir.path().join("smartdns-log.db");
    assert!(db
        .open(settings.to_str().unwrap(), log.to_str().unwrap())
        .is_err());
}

fn backup_of(dir: &Path, value: &str) -> std::path::PathBuf {
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let db = open_db(&source.join("smartdns.db"), &source.join("smartdns-log.db"));
    db.set_config(PASSWORD, value).unwrap();
    db.close();
    source.join("smartdns.db")
}

#[test]
fn test_system_backup_replaces_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    let log = dir.path().join("smartdns-log.db");
    let db = open_db(&settings, &log);
    db.set_config(PASSWORD, "current").unwrap();
    db.insert_domain(&vec![domain_data("a.com")]).unwrap();
    db.close();
    // sidecars of the replaced database must not be applied to the new one
    std::fs::write(dir.path().join("smartdns.db-journal"), b"junk").unwrap();
    std::fs::write(dir.path().join("smartdns.db-wal"), b"junk").unwrap();
    std::fs::copy(
        backup_of(dir.path(), "restored"),
        dir.path().join("smartdns.db.system-backup"),
    )
    .unwrap();

    let db = open_db(&settings, &log);
    assert_eq!(
        db.get_config(PASSWORD).unwrap().as_deref(),
        Some("restored")
    );
    assert_eq!(db.get_domain_list_count(None), 1);
    db.close();
    assert!(!dir.path().join("smartdns.db.system-backup").exists());
    assert!(!dir.path().join("smartdns.db-wal").exists());
    assert!(!dir.path().join("smartdns.db-journal").exists());
}

#[test]
fn test_system_backup_with_local_mark_is_a_leftover() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("smartdns.db");
    let log = dir.path().join("smartdns-log.db");
    let db = open_db(&settings, &log);
    db.set_config(PASSWORD, "current").unwrap();
    db.close();
    std::fs::copy(
        backup_of(dir.path(), "restored"),
        dir.path().join("smartdns.db.system-backup"),
    )
    .unwrap();
    std::fs::write(dir.path().join("smartdns.db.system-backup.local"), b"").unwrap();

    let db = open_db(&settings, &log);
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some("current"));
    assert!(!dir.path().join("smartdns.db.system-backup").exists());
    assert!(!dir.path().join("smartdns.db.system-backup.local").exists());
    assert!(!dir
        .path()
        .join("smartdns.db.system-backup.unusable")
        .exists());
}

fn assert_backup_refused(dir: &Path, prepare: impl FnOnce(&Path)) {
    let settings = dir.join("smartdns.db");
    let log = dir.join("smartdns-log.db");
    let db = open_db(&settings, &log);
    db.set_config(PASSWORD, "current").unwrap();
    db.close();
    prepare(&dir.join("smartdns.db.system-backup"));

    let db = open_db(&settings, &log);
    assert_eq!(db.get_config(PASSWORD).unwrap().as_deref(), Some("current"));
    db.close();
    assert!(!dir.join("smartdns.db.system-backup").exists());
    assert!(dir.join("smartdns.db.system-backup.unusable").exists());
}

#[test]
fn test_unusable_system_backup_is_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    assert_backup_refused(dir.path(), |copy| {
        std::fs::write(copy, vec![0x55u8; 9000]).unwrap()
    });

    // another schema: a backup of the closed release has version 1, a newer release a larger one
    for version in [1, 10001] {
        let dir = tempfile::tempdir().unwrap();
        assert_backup_refused(dir.path(), |copy| {
            std::fs::copy(backup_of(copy.parent().unwrap(), "restored"), copy).unwrap();
            Connection::open(copy)
                .unwrap()
                .execute("UPDATE schema_version SET version = ?1", [version])
                .unwrap();
        });
    }

    // not a SmartDNS database
    let dir = tempfile::tempdir().unwrap();
    assert_backup_refused(dir.path(), |copy| {
        Connection::open(copy)
            .unwrap()
            .execute_batch("CREATE TABLE other (a); INSERT INTO other VALUES (1)")
            .unwrap();
    });
}
