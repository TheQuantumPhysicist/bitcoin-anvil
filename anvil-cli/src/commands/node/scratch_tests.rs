#[test]
fn scratch_count_payload_bytes() {
    let mut lens: Vec<(&str, usize)> = Vec::new();
    let m = |lens: &mut Vec<(&'static str, usize)>, n: usize, name: &'static str| lens.push((name, n));
    m(&mut lens, 70016i32.to_le_bytes().len(), "version");
    m(&mut lens, 0u64.to_le_bytes().len(), "services");
    m(&mut lens, 0i64.to_le_bytes().len(), "timestamp");
    m(&mut lens, 0u64.to_le_bytes().len(), "recv_services");
    m(&mut lens, 16, "recv_ip");
    m(&mut lens, 0u16.to_le_bytes().len(), "recv_port");
    m(&mut lens, 0u64.to_le_bytes().len(), "from_services");
    m(&mut lens, 16, "from_ip");
    m(&mut lens, 0u16.to_le_bytes().len(), "from_port");
    m(&mut lens, 0u64.to_le_bytes().len(), "nonce");
    m(&mut lens, 4u8.to_le_bytes().len(), "ua_len");
    m(&mut lens, b"\x1b[31m".len(), "ua");
    m(&mut lens, 0i32.to_le_bytes().len(), "height");
    for (name, n) in &lens { eprintln!("{name} = {n}"); }
    eprintln!("sum = {}", lens.iter().map(|(_, n)| n).sum::<usize>() + 1);
}
