[package]
name = "praxis"
edition = "v0.13.3"
version = "0.1.0"

[dependencies]
ael = { path = ".gen/ael" }
packs = { path = ".gen/packs" }

[ael]
# Archived PX 0.2 scripts only. New Rust and browser sources must have owners.
ignore = ["demo.py", "kernel.py", "test_kernel.py", "produce/**", "consume/**", "inspect/**"]
