use pcap::Device;
use std::process;

fn main() {
    // Find monitor mode interface
    // todo: iterate Device::list()
    let interface_name = "wlan0mon";

    println!("Attempting to capture on: {}", interface_name);

    // open device for capturing
    let mut cap = match pcap::Capture::from_device(interface_name) {
        Ok(c) => c
            .promisc(true) // promiscuous mode
            .snaplen(5000)
            .timeout(1000)
            .open(),
        Err(e) => {
            eprintln!("Failed to open device: {}", e);
            process::exit(1);
        }
    }
    .expect("Failed to activate capture");

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                // packet data is a &[u8] slice containing the raw bytes
                println!("Captured packet! Length: {}", packet.header.len);

                // TODO: parse the 802.11 Header here
                analyze_80211_frame(packet.data);
            }
            Err(pcap::Error::TimeoutExpired) => {
                continue;
            }
            Err(e) => {
                eprintln!("Error capturing packet: {}", e);
                break;
            }
        }
    }
}

fn analyze_80211_frame(data: &[u8]) {
    if data.len() < 24 {
        return;
    }

    println!("First byte (Radiotap version usually): {:02x}", data[0]);
}
