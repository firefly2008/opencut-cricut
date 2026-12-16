use opencut_driver_cricut::capture::{self, analyze, Channel, Direction};

fn usbpcap_packet(endpoint: u8, data: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&27u16.to_le_bytes()); // headerLen
    p.extend_from_slice(&[0; 8]); // irpId
    p.extend_from_slice(&[0; 4]); // status
    p.extend_from_slice(&[0; 2]); // function
    p.push(0); // info
    p.extend_from_slice(&1u16.to_le_bytes()); // bus
    p.extend_from_slice(&5u16.to_le_bytes()); // device
    p.push(endpoint);
    p.push(3); // bulk
    p.extend_from_slice(&(data.len() as u32).to_le_bytes());
    p.extend_from_slice(data);
    p
}

fn block(typ: u32, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    while body.len() % 4 != 0 {
        body.push(0);
    }
    let len = (body.len() + 12) as u32;
    let mut b = typ.to_le_bytes().to_vec();
    b.extend_from_slice(&len.to_le_bytes());
    b.extend_from_slice(&body);
    b.extend_from_slice(&len.to_le_bytes());
    b
}

fn pcapng(linktype: u16, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut shb = 0x1A2B3C4Du32.to_le_bytes().to_vec();
    shb.extend_from_slice(&[1, 0, 0, 0]);
    shb.extend_from_slice(&[0xff; 8]);
    let mut f = block(0x0A0D0D0A, &shb);
    let mut idb = linktype.to_le_bytes().to_vec();
    idb.extend_from_slice(&[0, 0, 0, 0, 1, 0]);
    f.extend(block(1, &idb));
    for (i, p) in packets.iter().enumerate() {
        let mut epb = 0u32.to_le_bytes().to_vec();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&(1000 + i as u32 * 10).to_le_bytes());
        epb.extend_from_slice(&(p.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(p.len() as u32).to_le_bytes());
        epb.extend_from_slice(p);
        f.extend(block(6, &epb));
    }
    f
}

fn att_acl(op: u8, handle: u16, value: &[u8]) -> Vec<u8> {
    let l2len = (3 + value.len()) as u16;
    let mut p = vec![0x02];
    p.extend_from_slice(&0x2040u16.to_le_bytes()); // handle 0x040, PB=2 (start)
    p.extend_from_slice(&(l2len + 4).to_le_bytes());
    p.extend_from_slice(&l2len.to_le_bytes());
    p.extend_from_slice(&4u16.to_le_bytes());
    p.push(op);
    p.extend_from_slice(&handle.to_le_bytes());
    p.extend_from_slice(value);
    p
}

fn btsnoop(records: &[(bool, Vec<u8>)]) -> Vec<u8> {
    let mut f = b"btsnoop\0".to_vec();
    f.extend_from_slice(&1u32.to_be_bytes());
    f.extend_from_slice(&1002u32.to_be_bytes());
    for (i, (rx, d)) in records.iter().enumerate() {
        f.extend_from_slice(&(d.len() as u32).to_be_bytes());
        f.extend_from_slice(&(d.len() as u32).to_be_bytes());
        f.extend_from_slice(&(*rx as u32).to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        f.extend_from_slice(&(0x00dc_ddb3_0f2f_8000i64 + 5_000 + i as i64).to_be_bytes());
        f.extend_from_slice(d);
    }
    f
}

#[test]
fn reads_usbpcap_pcapng() {
    let f = pcapng(
        249,
        &[usbpcap_packet(0x02, b"PU0,0;"), usbpcap_packet(0x81, b"OK"), usbpcap_packet(0x81, b"")],
    );
    let imp = capture::import(&f).unwrap();
    assert_eq!(imp.messages.len(), 2);
    assert_eq!(imp.empty, 1);
    let m = &imp.messages[0];
    assert_eq!(m.dir, Direction::HostToDevice);
    assert_eq!(m.channel, Channel::Usb { device: 5, endpoint: 2 });
    assert_eq!(m.data, b"PU0,0;");
    assert_eq!(imp.messages[1].dir, Direction::DeviceToHost);
    assert_eq!(imp.messages[1].t_us, 10);
}

#[test]
fn reads_android_btsnoop() {
    let f = btsnoop(&[
        (false, att_acl(0x52, 0x0012, &[1, 2, 3])),
        (true, att_acl(0x1B, 0x0015, &[9])),
        (true, vec![0x04, 0x0e, 0x00]), // HCI-event: overslaan
    ]);
    let imp = capture::import(&f).unwrap();
    assert_eq!(imp.skipped, 1);
    assert_eq!(imp.messages[0].channel, Channel::Ble { handle: 0x12 });
    assert_eq!(imp.messages[0].data, vec![1, 2, 3]);
    assert_eq!(imp.messages[1].dir, Direction::DeviceToHost);
    let jsonl = capture::to_jsonl(&imp.messages);
    assert!(jsonl.starts_with("{\"t_us\":0,\"dir\":\"pc->machine\",\"channel\":\"ble:handle0x0012\",\"len\":3,\"hex\":\"010203\"}"));
}

#[test]
fn verdicts_text_vs_random() {
    let text: Vec<u8> = b"PU100,100;PD200,100,200,200;".repeat(20);
    // Deterministische pseudo-random bytes (xorshift) als "versleuteld".
    let mut x = 0x1234_5678u32;
    let noise: Vec<u8> = (0..4096)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    let f = pcapng(249, &[usbpcap_packet(0x02, &text), usbpcap_packet(0x04, &noise)]);
    let st = analyze::streams(&capture::import(&f).unwrap().messages);
    assert_eq!(st[0].verdict(), analyze::Verdict::Text);
    assert_eq!(st[1].verdict(), analyze::Verdict::LooksEncrypted);
    let spec = analyze::spec_template("test.pcapng", &st);
    assert!(spec.contains("waarschijnlijk versleuteld"));
}

#[test]
fn rejects_unknown_format_and_linktype() {
    assert_eq!(capture::import(b"hallo").unwrap_err(), capture::CaptureError::UnknownFormat);
    assert_eq!(
        capture::import(&pcapng(1, &[vec![0; 20]])).unwrap_err(),
        capture::CaptureError::UnsupportedLinkType(1)
    );
}

#[test]
fn truncated_file_is_error_not_panic() {
    let mut f = pcapng(249, &[usbpcap_packet(0x02, b"abc")]);
    f.truncate(f.len() - 6);
    assert!(capture::import(&f).is_err());
}
