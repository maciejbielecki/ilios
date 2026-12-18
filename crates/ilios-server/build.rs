//! Windows: embed the VERSIONINFO resource (see crates/ilios-winres). No-op elsewhere.

fn main() {
    ilios_winres::embed_version_info("ILIOS Server", "ilios-server");
}
