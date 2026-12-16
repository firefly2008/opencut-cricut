//! cricut-capture: leest een eigen opname (USBPcap/Wireshark of Android
//! btsnoop) en maakt een overzicht, JSON Lines en een spec-sjabloon.
//!
//! Gebruik:
//!   cricut-capture analyse <opname>
//!   cricut-capture export  <opname> [uit.jsonl]
//!   cricut-capture spec    <opname> [uit.md]

use std::process::ExitCode;

use opencut_driver_cricut::capture::{self, analyze};

fn usage() -> ExitCode {
    eprintln!(
        "gebruik:\n  cricut-capture analyse <opname>\n  cricut-capture export <opname> [uit.jsonl]\n  \
         cricut-capture spec <opname> [uit.md]\n\nopname: .pcapng/.pcap (USBPcap of Bluetooth H4) of btsnoop_hci.log"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(cmd), Some(path)) = (args.first(), args.get(1)) else {
        return usage();
    };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("kan {path} niet lezen: {e}");
            return ExitCode::FAILURE;
        }
    };
    let imp = match capture::import(&bytes) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "{} berichten met data, {} lege pakketten, {} overgeslagen (geen USB-bulk/BLE-ATT)",
        imp.messages.len(),
        imp.empty,
        imp.skipped
    );
    if imp.messages.is_empty() {
        eprintln!(
            "geen bruikbare data. Tip: filter in Wireshark op de Cricut (usb.idVendor == 0x20d0) \
             of controleer dat de HCI-snooplog aan stond tijdens het snijden"
        );
        return ExitCode::FAILURE;
    }
    let streams = analyze::streams(&imp.messages);
    let output = match cmd.as_str() {
        "analyse" | "analyze" => {
            print!("{}", analyze::report(&streams));
            return ExitCode::SUCCESS;
        }
        "export" => capture::to_jsonl(&imp.messages),
        "spec" => analyze::spec_template(path, &streams),
        _ => return usage(),
    };
    match args.get(2) {
        Some(out) => {
            if let Err(e) = std::fs::write(out, output) {
                eprintln!("kan {out} niet schrijven: {e}");
                return ExitCode::FAILURE;
            }
            eprintln!("geschreven: {out}");
        }
        None => print!("{output}"),
    }
    ExitCode::SUCCESS
}
