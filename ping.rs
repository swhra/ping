#!/usr/bin/env rust-script
//! ```cargo
//! [dependencies]
//! clap = { version = "4.6", features = ["derive"] }
//! hex = "0.4"
//! libc = "0.2"
//! smmalloc = "7.6"
//! ```

#[global_allocator]
static ALLOC: smmalloc::Smalloc = smmalloc::Smalloc::new();

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::mem;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::os::fd::RawFd;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;
use libc::{
    c_int, c_void, poll, pollfd, recvfrom, sendto, setsockopt, sockaddr, sockaddr_in,
    sockaddr_storage, socklen_t, AF_INET, INADDR_ANY, IPPROTO_ICMP, IPPROTO_IP, IPPROTO_UDP,
    IP_TOS, IP_TTL, POLLIN, SOCK_DGRAM, SOCK_RAW, SOL_SOCKET, SO_REUSEADDR,
};

const BASE_DPORT: u16 = 33434;
const MAGIC: &[u8; 8] = b"SRATRACE";

macro_rules! log_ln {
    ($dst:expr, $($arg:tt)*) => {
        writeln!($dst, $($arg)*)
            .and_then(|_| $dst.flush())
            .map_err(|e| e.to_string())
    };
}

#[derive(Parser, Debug)]
struct Args {
    #[arg(long)]
    dst: String,

    #[arg(long, default_value_t = 32)]
    max_ttl: u8,

    #[arg(long, default_value_t = 5)]
    probes: u32,

    #[arg(long, default_value_t = 4000)]
    timeout_ms: u64,

    #[arg(long, default_value_t = 1500)]
    gap_ms: u64,

    #[arg(long, default_value_t = 2500)]
    job_quiet_ms: u64,

    #[arg(long, default_value_t = 0)]
    sport: u16,

    #[arg(long, default_value_t = 300)]
    max_jobs: u32,

    #[arg(long, default_value_t = 2)]
    max_attempts_per_job: u32,

    #[arg(long, default_value_t = true)]
    log_unmatched_icmp: bool,

    #[arg(long, default_value_t = 128)]
    hex_len: usize,
}

#[derive(Clone, Debug, Eq)]
struct Job {
    ttl: u8,
    family: &'static str,
    payload_len: usize,
    tos: u8,
    dport_base: u16,
}

impl PartialEq for Job {
    fn eq(&self, other: &Self) -> bool {
        self.ttl == other.ttl
            && self.family == other.family
            && self.payload_len == other.payload_len
            && self.tos == other.tos
            && self.dport_base == other.dport_base
    }
}

impl Hash for Job {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ttl.hash(state);
        self.family.hash(state);
        self.payload_len.hash(state);
        self.tos.hash(state);
        self.dport_base.hash(state);
    }
}

#[derive(Clone, Debug)]
struct Probe {
    run_id: u128,
    seq: u64,
    ttl: u8,
    family: &'static str,
    payload_len: usize,
    tos: u8,
    sport: u16,
    dport: u16,
    probe_no: u32,
    dst: Ipv4Addr,
    sent_at: Instant,
}

#[derive(Clone, Debug, Default)]
struct Stats {
    sent: u32,
    matched: u32,
    terminal: u32,
    froms: BTreeMap<String, u32>,
    min_ms: Option<f64>,
    max_ms: Option<f64>,
    quote_payload_max: usize,
}

#[derive(Clone, Debug, Default)]
struct MplsLabel {
    label: u32,
    tc: u8,
    s: u8,
    ttl: u8,
}

#[derive(Clone, Debug)]
struct Icmp {
    recv_len: isize,
    packet_hex: String,
    quote_hex: String,

    outer_src: Option<Ipv4Addr>,
    outer_dst: Option<Ipv4Addr>,
    outer_ttl: Option<u8>,
    outer_tos: Option<u8>,
    outer_id: Option<u16>,
    outer_len: Option<u16>,

    icmp_type: Option<u8>,
    icmp_code: Option<u8>,

    kind: &'static str,

    q_src: Option<Ipv4Addr>,
    q_dst: Option<Ipv4Addr>,
    q_proto: Option<u8>,
    q_ttl: Option<u8>,
    q_tos: Option<u8>,
    q_id: Option<u16>,
    q_frag: Option<u16>,
    q_sport: Option<u16>,
    q_dport: Option<u16>,
    q_payload_quoted: usize,
    q_magic: bool,
    q_seq: Option<u64>,
    q_tail_magic: bool,
    q_tail_seq: Option<u64>,

    // rfc 1191 / rfc 4884 path learning functionality
    next_hop_mtu: Option<u16>,
    mpls_labels: Vec<MplsLabel>,
    if_index: Option<u32>,
    if_name: Option<String>,
    if_ip: Option<Ipv4Addr>,
    if_mtu: Option<u32>,
}

fn main() -> Result<(), String> {
    let args = Args::parse();
    let dst = resolve_v4(&args.dst)?;
    let run_id = now_nanos();

    let send_fd = unsafe { libc::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
    if send_fd < 0 {
        return Err(format!("udp socket failed: {}", io::Error::last_os_error()));
    }

    let recv_fd = unsafe { libc::socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) };
    if recv_fd < 0 {
        return Err(format!(
            "raw ICMP socket failed: {}. Try sudo.",
            io::Error::last_os_error()
        ));
    }

    set_reuseaddr(send_fd)?;

    let sport = if args.sport == 0 {
        choose_port(run_id)
    } else {
        args.sport
    };
    bind_udp(send_fd, sport)?;

    let stdout = io::stdout();
    let mut out = stdout.lock();

    let stderr = io::stderr();
    let mut log = stderr.lock();

    log_ln!(
        log,
        "decision run_id={} dst={} mode=frontier_brutal sport={} max_ttl={} probes={} timeout_ms={} gap_ms={}",
        run_id, dst, sport, args.max_ttl, args.probes, args.timeout_ms, args.gap_ms
    )?;

    let mut q = VecDeque::new();
    let mut attempts: HashMap<Job, u32> = HashMap::new();
    let mut stats: HashMap<(u8, &'static str, usize, u8, u16), Stats> = HashMap::new();
    let mut seq: u64 = 1;
    let mut jobs_done = 0u32;

    enqueue(
        &mut q,
        Job {
            ttl: 1,
            family: "udp_fixed",
            payload_len: 256,
            tos: 0,
            dport_base: BASE_DPORT,
        },
    );

    while let Some(job) = q.pop_front() {
        if job.ttl == 0 || job.ttl > args.max_ttl {
            continue;
        }

        let n_attempts = attempts.entry(job.clone()).or_insert(0);
        if *n_attempts >= args.max_attempts_per_job {
            continue;
        }
        *n_attempts += 1;

        jobs_done += 1;
        if jobs_done > args.max_jobs {
            log_ln!(
                log,
                "decision run_id={} action=stop reason=max_jobs jobs_done={}",
                run_id, jobs_done
            )?;
            break;
        }

        log_ln!(
            log,
            "decision run_id={} action=job_start ttl={} family={} payload={} tos={} dport_base={} attempt={}",
            run_id, job.ttl, job.family, job.payload_len, job.tos, job.dport_base, n_attempts
        )?;

        let before_matched = total_matched_for_ttl(&stats, job.ttl);

        let mut job_matched = 0u32;
        let mut job_terminal = false;

        for probe_no in 1..=args.probes {
            let dport = dport_for(&job, probe_no);

            let probe = Probe {
                run_id,
                seq,
                ttl: job.ttl,
                family: job.family,
                payload_len: job.payload_len,
                tos: job.tos,
                sport,
                dport,
                probe_no,
                dst,
                sent_at: Instant::now(),
            };

            let stat_key = (job.ttl, job.family, job.payload_len, job.tos, job.dport_base);
            stats.entry(stat_key).or_default().sent += 1;

            send_probe(send_fd, &probe, &mut log)?;

            let r = listen_for_probe(
                recv_fd,
                &probe,
                &mut out,
                &mut log,
                Duration::from_millis(args.timeout_ms),
                args.log_unmatched_icmp,
                args.hex_len,
            )?;

            if r.matched {
                job_matched += 1;

                let st = stats.entry(stat_key).or_default();
                st.matched += 1;
                if let Some(from) = r.from {
                    *st.froms.entry(from.to_string()).or_insert(0) += 1;
                }
                if let Some(ms) = r.ms {
                    st.min_ms = Some(st.min_ms.map(|x| x.min(ms)).unwrap_or(ms));
                    st.max_ms = Some(st.max_ms.map(|x| x.max(ms)).unwrap_or(ms));
                }
                st.quote_payload_max = st.quote_payload_max.max(r.quote_payload);
            }

            if r.terminal {
                job_terminal = true;
                stats.entry(stat_key).or_default().terminal += 1;
            }

            seq += 1;
            sleep_ms(args.gap_ms);
        }

        out.flush().map_err(|e| e.to_string())?;
        log.flush().map_err(|e| e.to_string())?;

        let after_matched = total_matched_for_ttl(&stats, job.ttl);

        log_ln!(
            log,
            "decision run_id={} action=job_summary ttl={} family={} payload={} tos={} matched={} terminal={}",
            run_id, job.ttl, job.family, job.payload_len, job.tos, job_matched, job_terminal
        )?;

        if job_terminal {
            log_ln!(
                log,
                "decision run_id={} action=terminal_seen ttl={} note=destination_or_final_error_reached",
                run_id, job.ttl
            )?;
            break;
        }

        if job_matched > 0 {
            enqueue(
                &mut q,
                Job {
                    ttl: job.ttl.saturating_add(1),
                    family: job.family,
                    payload_len: job.payload_len,
                    tos: job.tos,
                    dport_base: job.dport_base,
                },
            );

            if job_matched < args.probes {
                enqueue(
                    &mut q,
                    Job {
                        ttl: job.ttl,
                        family: job.family,
                        payload_len: job.payload_len,
                        tos: job.tos,
                        dport_base: job.dport_base,
                    },
                );
            }
        } else if near_known_edge(&stats, job.ttl) {
            let t = job.ttl;

            if t > 1 {
                enqueue(
                    &mut q,
                    Job {
                        ttl: t - 1,
                        family: "udp_fixed",
                        payload_len: 256,
                        tos: 0,
                        dport_base: BASE_DPORT,
                    },
                );
            }

            enqueue_variants(&mut q, t);
            enqueue_variants(&mut q, t.saturating_add(1));
        } else if before_matched == 0 && after_matched == 0 && job.ttl <= 2 {
            enqueue_variants(&mut q, job.ttl);
        }

        sleep_ms(args.job_quiet_ms);
    }

    log_ln!(log, "\nsummary run_id={} matched_path_evidence_only", run_id)?;

    let mut rows: Vec<_> = stats.iter().collect();
    rows.sort_by_key(|((ttl, family, payload, tos, dport), _)| {
        (*ttl, *family, *payload as u32, *tos as u32, *dport as u32)
    });

    for ((ttl, family, payload, tos, dport), st) in rows {
        if st.sent == 0 {
            continue;
        }

        let froms = st
            .froms
            .iter()
            .map(|(k, v)| format!("{}:{}", k, v))
            .collect::<Vec<_>>()
            .join("|");

        log_ln!(
            log,
            "summary ttl={} family={} payload={} tos={} dport_base={} sent={} matched={} terminal={} ms_min={} ms_max={} quote_payload_max={} froms={}",
            ttl,
            family,
            payload,
            tos,
            dport,
            st.sent,
            st.matched,
            st.terminal,
            opt_f64(st.min_ms),
            opt_f64(st.max_ms),
            st.quote_payload_max,
            froms
        )?;
    }

    unsafe {
        libc::close(send_fd);
        libc::close(recv_fd);
    }

    Ok(())
}

#[derive(Default)]
struct ProbeResult {
    matched: bool,
    terminal: bool,
    from: Option<Ipv4Addr>,
    ms: Option<f64>,
    quote_payload: usize,
}

fn enqueue(q: &mut VecDeque<Job>, job: Job) {
    if job.ttl > 0 {
        q.push_back(job);
    }
}

fn enqueue_variants(q: &mut VecDeque<Job>, ttl: u8) {
    if ttl == 0 {
        return;
    }

    let variants = [
        Job {
            ttl,
            family: "udp_fixed",
            payload_len: 64,
            tos: 0,
            dport_base: BASE_DPORT,
        },
        Job {
            ttl,
            family: "udp_fixed",
            payload_len: 512,
            tos: 0,
            dport_base: BASE_DPORT,
        },
        Job {
            ttl,
            family: "udp_fixed",
            payload_len: 256,
            tos: 16,
            dport_base: BASE_DPORT,
        },
        Job {
            ttl,
            family: "udp_fixed",
            payload_len: 256,
            tos: 40,
            dport_base: BASE_DPORT,
        },
        Job {
            ttl,
            family: "udp_classic",
            payload_len: 256,
            tos: 0,
            dport_base: BASE_DPORT,
        },
        Job {
            ttl,
            family: "udp_fixed",
            payload_len: 256,
            tos: 0,
            dport_base: 443,
        },
        Job {
            ttl,
            family: "udp_fixed",
            payload_len: 256,
            tos: 0,
            dport_base: 53,
        },
    ];

    for v in variants {
        q.push_back(v);
    }
}

fn near_known_edge(stats: &HashMap<(u8, &'static str, usize, u8, u16), Stats>, ttl: u8) -> bool {
    for delta in [-2i16, -1, 1, 2] {
        let t = ttl as i16 + delta;
        if t <= 0 {
            continue;
        }
        if total_matched_for_ttl(stats, t as u8) > 0 {
            return true;
        }
    }
    false
}

fn total_matched_for_ttl(
    stats: &HashMap<(u8, &'static str, usize, u8, u16), Stats>,
    ttl: u8,
) -> u32 {
    stats
        .iter()
        .filter(|((t, _, _, _, _), _)| *t == ttl)
        .map(|(_, s)| s.matched)
        .sum()
}

fn dport_for(job: &Job, probe_no: u32) -> u16 {
    match job.family {
        "udp_classic" => job
            .dport_base
            .wrapping_add((job.ttl as u16).wrapping_mul(64))
            .wrapping_add(probe_no as u16),
        _ => job.dport_base,
    }
}

fn send_probe<L: Write>(fd: RawFd, p: &Probe, log: &mut L) -> Result<(), String> {
    set_ttl(fd, p.ttl)?;
    set_tos(fd, p.tos)?;

    let payload = build_payload(p.run_id, p.seq, p.ttl, p.probe_no, p.payload_len);
    let sin = sockaddr_for(p.dst, p.dport);

    log_ln!(
        log,
        "decision run_id={} action=send seq={} ttl={} family={} payload={} tos={} sport={} dport={} probe={}",
        p.run_id, p.seq, p.ttl, p.family, p.payload_len, p.tos, p.sport, p.dport, p.probe_no
    )?;

    let n = unsafe {
        sendto(
            fd,
            payload.as_ptr() as *const c_void,
            payload.len(),
            0,
            &sin as *const sockaddr_in as *const sockaddr,
            mem::size_of::<sockaddr_in>() as socklen_t,
        )
    };

    if n < 0 {
        return Err(format!("sendto failed: {}", io::Error::last_os_error()));
    }

    log_ln!(
        log,
        "decision run_id={} action=send_ok seq={} bytes={}",
        p.run_id, p.seq, n
    )?;

    Ok(())
}

fn listen_for_probe<W: Write, L: Write>(
    fd: RawFd,
    p: &Probe,
    out: &mut W,
    log: &mut L,
    timeout: Duration,
    log_unmatched: bool,
    hex_len: usize,
) -> Result<ProbeResult, String> {
    let deadline = Instant::now() + timeout;
    let mut result = ProbeResult::default();

    loop {
        let now = Instant::now();
        if now >= deadline {
            if !result.matched {
                write_timeout(out, p, timeout)?;
            }
            return Ok(result);
        }

        let remain = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };

        let pr = unsafe { poll(&mut pfd as *mut pollfd, 1, remain) };
        if pr < 0 {
            return Err(format!("poll failed: {}", io::Error::last_os_error()));
        }
        if pr == 0 {
            if !result.matched {
                write_timeout(out, p, timeout)?;
            }
            return Ok(result);
        }

        let mut buf = vec![0u8; 65535];
        let mut from: sockaddr_storage = unsafe { mem::zeroed() };
        let mut from_len = mem::size_of::<sockaddr_storage>() as socklen_t;

        let n = unsafe {
            recvfrom(
                fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                &mut from as *mut sockaddr_storage as *mut sockaddr,
                &mut from_len as *mut socklen_t,
            )
        };

        if n < 0 {
            continue;
        }

        buf.truncate(n as usize);
        let icmp = parse_icmp(&buf, n, hex_len);

        let observed_seq = icmp.q_seq.or(icmp.q_tail_seq);
        let seq_ok = observed_seq == Some(p.seq);
        let dst_ok = icmp.q_dst == Some(p.dst);
        let sport_ok = icmp.q_sport == Some(p.sport);
        let dport_ok = icmp.q_dport == Some(p.dport);
        let tuple_ok = dst_ok && sport_ok && dport_ok;

        let matched = tuple_ok && (seq_ok || observed_seq.is_none());
        let terminal = matched
            && icmp.icmp_type == Some(3)
            && icmp.icmp_code == Some(3)
            && icmp.outer_src == Some(p.dst);

        let match_level = if matched && seq_ok {
            "flow_tuple_seq_ok"
        } else if matched && observed_seq.is_none() {
            "flow_tuple_seq_absent"
        } else if tuple_ok {
            "flow_tuple_only_wrong_seq"
        } else if dst_ok {
            "dst_only"
        } else {
            "none"
        };

        if matched {
            let ms = p.sent_at.elapsed().as_secs_f64() * 1000.0;
            result.matched = true;
            result.terminal |= terminal;
            result.from = icmp.outer_src;
            result.ms = Some(ms);
            result.quote_payload = result.quote_payload.max(icmp.q_payload_quoted);
        }

        if terminal {
            result.terminal = true;
        }

        if matched || log_unmatched {
            write_icmp_row(
                out,
                p,
                &icmp,
                matched,
                terminal,
                match_level,
                dst_ok,
                sport_ok,
                dport_ok,
                observed_seq,
            )?;
        }

        log_ln!(
            log,
            "decision run_id={} action=recv seq={} from={} type={} code={} kind={} matched={} terminal={} match_level={}",
            p.run_id,
            p.seq,
            opt_ip(icmp.outer_src),
            opt_u8(icmp.icmp_type),
            opt_u8(icmp.icmp_code),
            icmp.kind,
            matched,
            terminal,
            match_level
        )?;

        if matched {
            return Ok(result);
        }
    }
}

fn write_timeout<W: Write>(
    w: &mut W,
    p: &Probe,
    timeout: Duration,
) -> Result<(), String> {
    log_ln!(
        w,
        "probe run_id={} seq={} ttl={} family={} payload_len={} tos={} sport={} dport={} probe={} status=timeout event_ms={:.3} recv_len=-1 matched=false terminal=false match_level=none \
         next_hop_mtu= mpls_labels= if_index= if_name= if_ip= if_mtu= packet_hex= quote_hex=",
        p.run_id,
        p.seq,
        p.ttl,
        p.family,
        p.payload_len,
        p.tos,
        p.sport,
        p.dport,
        p.probe_no,
        timeout.as_secs_f64() * 1000.0
    )
}

#[allow(clippy::too_many_arguments)]
fn write_icmp_row<W: Write>(
    w: &mut W,
    p: &Probe,
    icmp: &Icmp,
    matched: bool,
    terminal: bool,
    match_level: &str,
    dst_ok: bool,
    sport_ok: bool,
    dport_ok: bool,
    observed_seq: Option<u64>,
) -> Result<(), String> {
    let event_ms = p.sent_at.elapsed().as_secs_f64() * 1000.0;
    let seq_delta = observed_seq.map(|s| s as i128 - p.seq as i128);

    let mpls_str = icmp
        .mpls_labels
        .iter()
        .map(|l| format!("{}:{}:{}:{}", l.label, l.tc, l.s, l.ttl))
        .collect::<Vec<_>>()
        .join("|");

    log_ln!(
        w,
        "probe run_id={} seq={} ttl={} family={} payload_len={} tos={} sport={} dport={} probe={} \
         status=recv event_ms={:.3} recv_len={} from={} outer_dst={} outer_ttl={} outer_tos={} outer_id={} outer_len={} \
         icmp_type={} icmp_code={} icmp_meaning=\"{}\" kind={} \
         q_src={} q_dst={} q_proto={} q_ttl={} q_tos={} q_id={} q_frag={} q_sport={} q_dport={} \
         q_payload_quoted={} q_magic={} q_seq={} q_tail_magic={} q_tail_seq={} \
         seq_delta={} dst_ok={} sport_ok={} dport_ok={} matched={} terminal={} match_level={} \
         next_hop_mtu={} mpls_labels={} if_index={} if_name={} if_ip={} if_mtu={} \
         packet_hex={} quote_hex={}",
        p.run_id,
        p.seq,
        p.ttl,
        p.family,
        p.payload_len,
        p.tos,
        p.sport,
        p.dport,
        p.probe_no,
        event_ms,
        icmp.recv_len,
        opt_ip(icmp.outer_src),
        opt_ip(icmp.outer_dst),
        opt_u8(icmp.outer_ttl),
        opt_u8(icmp.outer_tos),
        opt_u16(icmp.outer_id),
        opt_u16(icmp.outer_len),
        opt_u8(icmp.icmp_type),
        opt_u8(icmp.icmp_code),
        icmp_meaning(icmp.icmp_type, icmp.icmp_code),
        icmp.kind,
        opt_ip(icmp.q_src),
        opt_ip(icmp.q_dst),
        opt_u8(icmp.q_proto),
        opt_u8(icmp.q_ttl),
        opt_u8(icmp.q_tos),
        opt_u16(icmp.q_id),
        opt_u16(icmp.q_frag),
        opt_u16(icmp.q_sport),
        opt_u16(icmp.q_dport),
        icmp.q_payload_quoted,
        icmp.q_magic,
        opt_u64(icmp.q_seq),
        icmp.q_tail_magic,
        opt_u64(icmp.q_tail_seq),
        seq_delta.map(|x| x.to_string()).unwrap_or_default(),
        dst_ok,
        sport_ok,
        dport_ok,
        matched,
        terminal,
        match_level,
        opt_u16(icmp.next_hop_mtu),
        mpls_str,
        icmp.if_index.map(|x| x.to_string()).unwrap_or_default(),
        icmp.if_name.clone().unwrap_or_default(),
        opt_ip(icmp.if_ip),
        icmp.if_mtu.map(|x| x.to_string()).unwrap_or_default(),
        icmp.packet_hex,
        icmp.quote_hex
    )
}

fn parse_icmp(buf: &[u8], recv_len: isize, hex_len: usize) -> Icmp {
    let mut x = Icmp {
        recv_len,
        packet_hex: hex_limited(buf, hex_len),
        quote_hex: String::new(),
        outer_src: None,
        outer_dst: None,
        outer_ttl: None,
        outer_tos: None,
        outer_id: None,
        outer_len: None,
        icmp_type: None,
        icmp_code: None,
        kind: "malformed_or_short",
        q_src: None,
        q_dst: None,
        q_proto: None,
        q_ttl: None,
        q_tos: None,
        q_id: None,
        q_frag: None,
        q_sport: None,
        q_dport: None,
        q_payload_quoted: 0,
        q_magic: false,
        q_seq: None,
        q_tail_magic: false,
        q_tail_seq: None,
        // path learning additions
        next_hop_mtu: None,
        mpls_labels: Vec::new(),
        if_index: None,
        if_name: None,
        if_ip: None,
        if_mtu: None,
    };

    if buf.len() < 28 {
        return x;
    }

    let ver = buf[0] >> 4;
    let ihl = ((buf[0] & 0x0f) as usize) * 4;
    if ver != 4 || ihl < 20 || buf.len() < ihl + 8 {
        return x;
    }

    x.outer_tos = Some(buf[1]);
    x.outer_len = Some(plausible_ip_len(&buf[2..4], buf.len()));
    x.outer_id = Some(be16(&buf[4..6]));
    x.outer_ttl = Some(buf[8]);
    x.outer_src = Some(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
    x.outer_dst = Some(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));

    let icmp = &buf[ihl..];
    if icmp.len() < 8 {
        return x;
    }

    x.icmp_type = Some(icmp[0]);
    x.icmp_code = Some(icmp[1]);
    x.kind = match (x.icmp_type, x.icmp_code) {
        (Some(11), Some(0)) => "time_exceeded_for_probe",
        (Some(3), Some(3)) => "destination_port_unreachable",
        (Some(3), Some(_)) => "destination_unreachable_other",
        _ => "icmp_other",
    };

    // rfc 1191 next-hop MTU parsing on Fragmentation Needed (Type 3 Code 4)
    if x.icmp_type == Some(3) && x.icmp_code == Some(4) {
        x.next_hop_mtu = Some(be16(&icmp[6..8]));
    }

    // rfc 4884 multi-part ICMP extn struct parsing
    let length_word = icmp[5];
    if length_word > 0 && (x.icmp_type == Some(3) || x.icmp_type == Some(11)) {
        let ext_offset = 8 + (length_word as usize * 4);
        if icmp.len() >= ext_offset + 4 {
            let version = icmp[ext_offset] >> 4;
            if version == 2 {
                let mut obj_offset = ext_offset + 4;
                while obj_offset + 4 <= icmp.len() {
                    let obj_len = be16(&icmp[obj_offset..obj_offset + 2]) as usize;
                    if obj_len < 4 || obj_offset + obj_len > icmp.len() {
                        break;
                    }
                    let class_num = icmp[obj_offset + 2];
                    let c_type = icmp[obj_offset + 3];
                    let payload = &icmp[obj_offset + 4..obj_offset + obj_len];

                    match class_num {
                        1 => {
                            // rfc 4950 MPLS label stack class
                            if c_type == 1 {
                                let mut i = 0;
                                while i + 4 <= payload.len() {
                                    let val = be32(&payload[i..i + 4]);
                                    let label = val >> 12;
                                    let tc = ((val >> 9) & 0x07) as u8;
                                    let s = ((val >> 8) & 0x01) as u8;
                                    let ttl = (val & 0xFF) as u8;
                                    x.mpls_labels.push(MplsLabel { label, tc, s, ttl });
                                    i += 4;
                                }
                            }
                        }
                        2 => {
                            // rfc 5837 interface information object
                            let mut i = 0;
                            while i + 2 <= payload.len() {
                                let sub_type = payload[i];
                                let sub_len = payload[i + 1] as usize;
                                if sub_len < 2 || i + sub_len > payload.len() {
                                    break;
                                }
                                let sub_payload = &payload[i + 2..i + sub_len];
                                match sub_type {
                                    4 => {
                                        if sub_payload.len() >= 4 {
                                            x.if_index = Some(be32(&sub_payload[0..4]));
                                        }
                                    }
                                    5 => {
                                        if sub_payload.len() >= 4 {
                                            let af = be16(&sub_payload[0..2]);
                                            if af == 1 && sub_payload.len() >= 6 {
                                                x.if_ip = Some(Ipv4Addr::new(
                                                    sub_payload[2],
                                                    sub_payload[3],
                                                    sub_payload[4],
                                                    sub_payload[5],
                                                ));
                                            }
                                        }
                                    }
                                    6 => {
                                        if let Ok(s) = std::str::from_utf8(sub_payload) {
                                            x.if_name = Some(s.trim_end_matches('\0').to_string());
                                        }
                                    }
                                    7 => {
                                        if sub_payload.len() >= 4 {
                                            x.if_mtu = Some(be32(&sub_payload[0..4]));
                                        }
                                    }
                                    _ => {}
                                }
                                i += sub_len;
                            }
                        }
                        _ => {}
                    }
                    obj_offset += obj_len;
                }
            }
        }
    }

    let quote = &icmp[8..];
    x.quote_hex = hex_limited(quote, hex_len);

    if quote.len() < 20 {
        return x;
    }

    let qver = quote[0] >> 4;
    let qihl = ((quote[0] & 0x0f) as usize) * 4;
    if qver != 4 || qihl < 20 || quote.len() < qihl {
        return x;
    }

    x.q_tos = Some(quote[1]);
    x.q_id = Some(be16(&quote[4..6]));
    x.q_frag = Some(be16(&quote[6..8]));
    x.q_ttl = Some(quote[8]);
    x.q_proto = Some(quote[9]);
    x.q_src = Some(Ipv4Addr::new(quote[12], quote[13], quote[14], quote[15]));
    x.q_dst = Some(Ipv4Addr::new(quote[16], quote[17], quote[18], quote[19]));

    if x.q_proto == Some(17) && quote.len() >= qihl + 8 {
        let udp = &quote[qihl..];
        x.q_sport = Some(be16(&udp[0..2]));
        x.q_dport = Some(be16(&udp[2..4]));

        let payload = &udp[8..];
        x.q_payload_quoted = payload.len();

        if payload.len() >= 16 && &payload[0..8] == MAGIC {
            x.q_magic = true;
            x.q_seq = Some(be64(&payload[8..16]));
        }

        if payload.len() >= 16 {
            let tail = &payload[payload.len() - 16..];
            if &tail[0..8] == MAGIC {
                x.q_tail_magic = true;
                x.q_tail_seq = Some(be64(&tail[8..16]));
            }
        }
    }

    x
}

fn build_payload(run_id: u128, seq: u64, ttl: u8, probe_no: u32, len: usize) -> Vec<u8> {
    let len = len.max(64);
    let mut v = vec![0u8; len];

    v[0..8].copy_from_slice(MAGIC);
    v[8..16].copy_from_slice(&seq.to_be_bytes());
    v[16..24].copy_from_slice(&(run_id as u64).to_be_bytes());
    v[24..28].copy_from_slice(&(ttl as u32).to_be_bytes());
    v[28..32].copy_from_slice(&probe_no.to_be_bytes());

    let mut z = seq ^ (run_id as u64) ^ ((ttl as u64) << 32) ^ probe_no as u64;
    for b in &mut v[32..] {
        z ^= z << 13;
        z ^= z >> 7;
        z ^= z << 17;
        *b = (z & 0xff) as u8;
    }

    let tail = len - 16;
    v[tail..tail + 8].copy_from_slice(MAGIC);
    v[tail + 8..tail + 16].copy_from_slice(&seq.to_be_bytes());

    v
}

fn resolve_v4(s: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return Ok(ip);
    }

    for a in (s, 0)
        .to_socket_addrs()
        .map_err(|e| format!("resolve failed: {e}"))?
    {
        if let SocketAddr::V4(v4) = a {
            return Ok(*v4.ip());
        }
    }

    Err(format!("no IPv4 address found for {s}"))
}

fn set_reuseaddr(fd: RawFd) -> Result<(), String> {
    let yes: c_int = 1;
    let r = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &yes as *const c_int as *const c_void,
            mem::size_of::<c_int>() as socklen_t,
        )
    };
    if r < 0 {
        return Err(format!(
            "setsockopt SO_REUSEADDR failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn bind_udp(fd: RawFd, sport: u16) -> Result<(), String> {
    let sin = sockaddr_any(sport);
    let r = unsafe {
        libc::bind(
            fd,
            &sin as *const sockaddr_in as *const sockaddr,
            mem::size_of::<sockaddr_in>() as socklen_t,
        )
    };

    if r < 0 {
        return Err(format!(
            "bind UDP sport={} failed: {}",
            sport,
            io::Error::last_os_error()
        ));
    }

    Ok(())
}

fn set_ttl(fd: RawFd, ttl: u8) -> Result<(), String> {
    let v: c_int = ttl as c_int;
    let r = unsafe {
        setsockopt(
            fd,
            IPPROTO_IP,
            IP_TTL,
            &v as *const c_int as *const c_void,
            mem::size_of::<c_int>() as socklen_t,
        )
    };
    if r < 0 {
        return Err(format!(
            "setsockopt IP_TTL failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn set_tos(fd: RawFd, tos: u8) -> Result<(), String> {
    let v: c_int = tos as c_int;
    let r = unsafe {
        setsockopt(
            fd,
            IPPROTO_IP,
            IP_TOS,
            &v as *const c_int as *const c_void,
            mem::size_of::<c_int>() as socklen_t,
        )
    };
    if r < 0 {
        return Err(format!(
            "setsockopt IP_TOS failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn sockaddr_for(ip: Ipv4Addr, port: u16) -> sockaddr_in {
    sockaddr_in {
        sin_len: mem::size_of::<sockaddr_in>() as u8,
        sin_family: AF_INET as u8,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
fn sockaddr_for(ip: Ipv4Addr, port: u16) -> sockaddr_in {
    sockaddr_in {
        sin_family: AF_INET as u16,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn sockaddr_any(port: u16) -> sockaddr_in {
    sockaddr_in {
        sin_len: mem::size_of::<sockaddr_in>() as u8,
        sin_family: AF_INET as u8,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: INADDR_ANY },
        sin_zero: [0; 8],
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
fn sockaddr_any(port: u16) -> sockaddr_in {
    sockaddr_in {
        sin_family: AF_INET as u16,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: INADDR_ANY },
        sin_zero: [0; 8],
    }
}

fn choose_port(run_id: u128) -> u16 {
    49152 + ((run_id as u64 ^ (run_id >> 64) as u64) % 12000) as u16
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_nanos()
}

fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

fn plausible_ip_len(b: &[u8], available: usize) -> u16 {
    let be = be16(b);
    let le = u16::from_le_bytes([b[0], b[1]]);

    if be >= 20 && be as usize <= available {
        be
    } else if le >= 20 && le as usize <= available {
        le
    } else {
        be
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn hex_limited(b: &[u8], max: usize) -> String {
    if max == 0 {
        String::new()
    } else {
        hex::encode(&b[..b.len().min(max)])
    }
}

fn opt_ip(x: Option<Ipv4Addr>) -> String {
    x.map(|v| v.to_string()).unwrap_or_default()
}

fn opt_u8(x: Option<u8>) -> String {
    x.map(|v| v.to_string()).unwrap_or_default()
}

fn opt_u16(x: Option<u16>) -> String {
    x.map(|v| v.to_string()).unwrap_or_default()
}

fn opt_u64(x: Option<u64>) -> String {
    x.map(|v| v.to_string()).unwrap_or_default()
}

fn opt_f64(x: Option<f64>) -> String {
    x.map(|v| format!("{:.3}", v)).unwrap_or_default()
}

fn icmp_meaning(t: Option<u8>, c: Option<u8>) -> &'static str {
    match (t, c) {
        (Some(0), Some(0)) => "echo_reply",
        (Some(3), Some(0)) => "net_unreachable",
        (Some(3), Some(1)) => "host_unreachable",
        (Some(3), Some(2)) => "protocol_unreachable",
        (Some(3), Some(3)) => "port_unreachable",
        (Some(3), Some(4)) => "fragmentation_needed",
        (Some(3), Some(9)) => "communication_with_dest_net_admin_prohibited",
        (Some(3), Some(10)) => "communication_with_dest_host_admin_prohibited",
        (Some(3), Some(13)) => "communication_admin_prohibited",
        (Some(5), _) => "redirect",
        (Some(8), Some(0)) => "echo_request",
        (Some(11), Some(0)) => "ttl_exceeded_in_transit",
        (Some(11), Some(1)) => "fragment_reassembly_time_exceeded",
        (Some(12), Some(_)) => "parameter_problem",
        _ => "icmp_other",
    }
}
