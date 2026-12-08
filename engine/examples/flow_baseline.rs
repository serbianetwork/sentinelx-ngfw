use engine::dpi::flow::TcpFlowManager;
use engine::dpi::stream::{TcpFlowKey, TcpSegment};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const FLOWS: u16 = 1000;
const BATCHES: usize = 100;

fn main() {
    let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let start = Instant::now();

    for _batch in 0..BATCHES {
        let mut manager = TcpFlowManager::with_limit(FLOWS as usize);
        for port in 0..FLOWS {
            let key = TcpFlowKey {
                source_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, (port / 250) as u8 + 1)),
                destination_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1)),
                source_port: 10000 + port,
                destination_port: 80,
            };

            let segment = TcpSegment {
                sequence_number: 1000,
                syn: false,
                fin: false,
                rst: false,
                payload: payload.clone(),
            };

            black_box(manager.process_segment(key, &segment).unwrap());
        }
        assert_eq!(manager.flow_count(), FLOWS as usize);
        black_box(manager);
    }

    let elapsed = start.elapsed();
    println!("SentinelX TCP Flow Baseline");
    println!("Flows processed: {}", FLOWS as usize * BATCHES);
    println!("Elapsed: {:.3} ms", elapsed.as_secs_f64() * 1000.0);
    println!(
        "Flow rate: {:.0} flows/s",
        (FLOWS as f64 * BATCHES as f64) / elapsed.as_secs_f64()
    );
}
