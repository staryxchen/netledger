pub fn embedded_elf() -> &'static [u8] {
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/netledger.bpf.o"))
}
