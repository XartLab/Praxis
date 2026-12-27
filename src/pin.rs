//! Host filesystem adapter over pure `praxis_kernel::pin` with AnTT-style `read_back` atomic writes.

pub use praxis_kernel::pin::{
    compute_pins_pure, compute_spec_pins_pure, format_pins, parse_pins, verify_pins, ArtifactMap,
    PinDrift, EXIT_SPEC_TAMPER,
};

use crate::ir::Program;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Compute canonical SHA-256 pins by loading bound artifacts from `base_dir` into an `ArtifactMap`
/// and delegating to the pure zero-I/O `praxis_kernel::pin::compute_pins_pure`.
pub fn compute_pins(prog: &Program, base_dir: Option<&Path>) -> BTreeMap<String, String> {
    let mut artifacts = ArtifactMap::new();
    if let Some(dir) = base_dir {
        for s in &prog.subjects {
            if let Some(art) = &s.artifact {
                if !artifacts.contains_key(art) {
                    if let Ok(bytes) = fs::read(dir.join(art)) {
                        artifacts.insert(art.clone(), bytes);
                    }
                }
            }
        }
    }
    compute_pins_pure(prog, &artifacts)
}

/// Write a `.pins` lockfile via `write_temp -> read_back(parse_pins) -> atomic rename`.
pub fn write_pins_file(path: &Path, pins: &BTreeMap<String, String>) -> Result<(), String> {
    let formatted = format_pins(pins);
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    fs::write(&tmp, &formatted)
        .map_err(|e| format!("cannot write temp pins file '{}': {e}", tmp.display()))?;
    let read_back = fs::read_to_string(&tmp).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("read_back failed for pins temp '{}': {e}", tmp.display())
    })?;
    let decoded = parse_pins(&read_back).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("read_back decode failed for pins '{}': {e}", path.display())
    })?;
    if decoded != *pins {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "read_back integrity mismatch for pins '{}': decoded entries differ from written map",
            path.display()
        ));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("atomic rename to pins '{}' failed: {e}", path.display())
    })?;
    Ok(())
}

pub fn read_pins_file(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("cannot read pins file '{}': {e}", path.display()))?;
    parse_pins(&content)
}
