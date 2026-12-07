use engine::dpi::stream::{TcpSegment, TcpStream};
use std::hint::black_box;
use std::time::Instant;

const STREAMS: usize = 100_000;
const SEGMENTS: usize = 16;
const PAYLOAD_SIZE: usize = 1_024;

fn main() {
    let payload = vec![b'A'; PAYLOAD_SIZE];
    let mut latencies = Vec::with_capacity(STREAMS);
    let mut total_bytes = 0usize;
    let mut total_segments = 0usize;

    let benchmark_start = Instant::now();

    for stream_id in 0..STREAMS {
        let mut stream = TcpStream::new();
        let stream_start = Instant::now();
        let initial_sequence = 1_000_000u32 + (stream_id as u32 * 100_000);

        for index in 0..SEGMENTS {
            let segment = TcpSegment {
                sequence_number: initial_sequence.wrapping_add((index * PAYLOAD_SIZE) as u32),
                syn: false,
                fin: false,
                rst: false,
                payload: payload.clone(),
            };

            let assembled = stream
                .push_segment(black_box(&segment))
                .expect("valid benchmark segment");

            black_box(assembled);
            total_bytes += PAYLOAD_SIZE;
            total_segments += 1;
        }

        assert_eq!(stream.assembled_data().len(), SEGMENTS * PAYLOAD_SIZE);
        latencies.push(stream_start.elapsed().as_nanos());
        black_box(stream);
    }

    let elapsed = benchmark_start.elapsed();
    latencies.sort_unstable();

    let seconds = elapsed.as_secs_f64();
    let percentile = |p: usize| latencies[(latencies.len() - 1) * p / 100];

    println!("SentinelX TCP Reassembly Baseline");
    println!("Streams:             {STREAMS}");
    println!("Segments:            {total_segments}");
    println!("Payload:             {} MiB", total_bytes / 1_048_576);
    println!("Elapsed:             {:.3} s", seconds);
    println!(
        "Throughput:          {:.2} MiB/s",
        total_bytes as f64 / 1_048_576.0 / seconds
    );
    println!(
        "Segment rate:        {:.0} segments/s",
        total_segments as f64 / seconds
    );
    println!(
        "Stream latency p50:  {:.2} us",
        percentile(50) as f64 / 1_000.0
    );
    println!(
        "Stream latency p95:  {:.2} us",
        percentile(95) as f64 / 1_000.0
    );
    println!(
        "Stream latency p99:  {:.2} us",
        percentile(99) as f64 / 1_000.0
    );
}
