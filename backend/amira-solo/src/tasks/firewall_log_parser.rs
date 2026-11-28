//! UFW firewall log parser.
//!
//! Reads `/var/log/ufw.log` starting from a stored byte offset, parses new
//! UFW log lines, inserts them into the `firewall_logs` table, and updates
//! the offset.  Runs every 60 seconds.

use std::io::SeekFrom;
use std::time::Duration;

use regex_lite::Regex;
use sqlx::PgPool;
use tokio::io::AsyncReadExt;

/// Main task loop -- runs forever, parsing new log lines every `interval_secs`.
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Firewall log parser started");

    // Compile the regex once outside the loop.
    let re = match build_ufw_regex() {
        Some(r) => r,
        None => {
            tracing::error!("Failed to compile UFW log regex, task disabled");
            return;
        }
    };

    loop {
        match parse_new_lines(&db, &re).await {
            Ok(count) => {
                if count > 0 {
                    tracing::debug!(count, "Firewall log entries parsed");
                }
            }
            Err(e) => tracing::error!(error = %e, "Firewall log parser failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

/// Build a regex to parse UFW log fields.
///
/// Example line:
/// ```text
/// Feb 25 10:30:15 server kernel: [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=1.2.3.4 DST=5.6.7.8 ... PROTO=TCP SPT=12345 DPT=443
/// ```
fn build_ufw_regex() -> Option<Regex> {
    Regex::new(
        r"\[UFW\s+(BLOCK|ALLOW|AUDIT|LIMIT)\].*?IN=(\S*)\s.*?SRC=(\S+)\s.*?DST=(\S+)\s.*?PROTO=(\S+)(?:.*?SPT=(\d+))?(?:.*?DPT=(\d+))?"
    ).ok()
}

const LOG_PATH: &str = "/var/log/ufw.log";

async fn parse_new_lines(
    db: &PgPool,
    re: &Regex,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    // Get current stored offset.
    let offset_row: Option<(i64,)> =
        sqlx::query_as("SELECT byte_offset FROM firewall_log_offset WHERE id = 1")
            .fetch_optional(db)
            .await?;

    let stored_offset = offset_row.map_or(0i64, |(off,)| off);

    // Check if the log file exists and get its size.
    let metadata = match tokio::fs::metadata(LOG_PATH).await {
        Ok(m) => m,
        Err(_) => return Ok(0), // File does not exist yet, nothing to parse.
    };

    #[allow(clippy::cast_possible_wrap)]
    let file_size = metadata.len() as i64;

    // If file was truncated (rotated), reset offset to 0.
    let read_offset = if stored_offset > file_size {
        tracing::info!("UFW log appears to have been rotated, resetting offset");
        0
    } else {
        stored_offset
    };

    // Nothing new to read.
    if read_offset >= file_size {
        return Ok(0);
    }

    // Open file and seek to the offset.
    let mut file = tokio::fs::File::open(LOG_PATH).await?;

    #[allow(clippy::cast_sign_loss)]
    {
        use tokio::io::AsyncSeekExt;
        file.seek(SeekFrom::Start(read_offset as u64)).await?;
    }

    // Read new data (cap at 1 MB per iteration to avoid memory issues).
    let max_read: usize = 1_048_576;
    #[allow(clippy::cast_sign_loss)]
    let bytes_available = (file_size - read_offset) as usize;
    let to_read = bytes_available.min(max_read);

    let mut buf = vec![0u8; to_read];
    let bytes_read = file.read(&mut buf).await?;
    buf.truncate(bytes_read);

    let content = String::from_utf8_lossy(&buf);

    // Parse lines and insert into the database.
    let mut count = 0usize;
    for line in content.lines() {
        if let Some(caps) = re.captures(line) {
            let action = caps.get(1).map_or("", |m| m.as_str());
            let interface = caps.get(2).map_or("", |m| m.as_str());
            let src_ip = caps.get(3).map_or("", |m| m.as_str());
            let dst_ip = caps.get(4).map_or("", |m| m.as_str());
            let protocol = caps.get(5).map_or("", |m| m.as_str());
            let src_port: Option<i32> = caps.get(6).and_then(|m| m.as_str().parse().ok());
            let dst_port: Option<i32> = caps.get(7).and_then(|m| m.as_str().parse().ok());

            // Determine direction from the action context (IN= present means inbound).
            let direction: Option<&str> = if !interface.is_empty() {
                Some("IN")
            } else {
                None
            };

            sqlx::query(
                r#"
                INSERT INTO firewall_logs
                    (action, direction, src_ip, dst_ip, protocol, src_port, dst_port,
                     interface, logged_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                "#,
            )
            .bind(action)
            .bind(direction)
            .bind(src_ip)
            .bind(dst_ip)
            .bind(protocol)
            .bind(src_port)
            .bind(dst_port)
            .bind(interface)
            .execute(db)
            .await?;

            count += 1;
        }
    }

    // Update the stored offset.
    #[allow(clippy::cast_possible_wrap)]
    let new_offset = read_offset + bytes_read as i64;

    sqlx::query(
        r#"
        INSERT INTO firewall_log_offset (id, byte_offset, updated_at)
        VALUES (1, $1, NOW())
        ON CONFLICT (id) DO UPDATE
        SET byte_offset = $1, updated_at = NOW()
        "#,
    )
    .bind(new_offset)
    .execute(db)
    .await?;

    Ok(count)
}
