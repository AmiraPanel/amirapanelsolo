//! Two migration files with the same version number: sqlx (and the upgrade
//! scripts, which apply every version missing from `_sqlx_migrations`) treat
//! the second one as already applied, so its tables never get created. Seen
//! when two branches each added a migration with the same timestamp.

use std::collections::HashMap;

#[test]
fn migration_versions_are_unique() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut seen: HashMap<String, String> = HashMap::new();
    for entry in std::fs::read_dir(&dir).expect("migrations dir") {
        let name = entry.expect("dir entry").file_name().to_string_lossy().into_owned();
        if !name.ends_with(".sql") {
            continue;
        }
        let version: String = name.chars().take_while(|c| c.is_ascii_digit()).collect();
        assert!(!version.is_empty(), "{name}: no version prefix");
        if let Some(other) = seen.insert(version.clone(), name.clone()) {
            panic!("migration version {version} used twice: {other} and {name}");
        }
    }
}
