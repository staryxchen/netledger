use aya::Ebpf;

pub fn embedded_elf() -> &'static [u8] {
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/netledger.bpf.o"))
}

pub fn load_embedded() -> Result<Ebpf, aya::EbpfError> {
    Ebpf::load(embedded_elf())
}
