//! Loss detection and congestion control, as defined by RFC 9002.
//!
//! The [`Recovery`] struct tracks the packets that have been sent and not acknowledged yet,
//! estimates the round-trip time of the connection, determines which packets are lost, and
//! limits the amount of data in flight with the NewReno algorithm.
//!
//! Each packet is associated with an opaque `T`, which is given back to the user when the
//! packet is acknowledged or declared lost. This struct isn't aware of the content of packets.

use crate::tls::Level;
use alloc::{collections::BTreeMap, vec::Vec};
use core::{ops::Range, time::Duration};

/// State of the loss detection and congestion control of a connection.
pub struct Recovery<T> {
    /// State specific to each packet number space.
    spaces: [Space<T>; 3],
    /// `true` if the local endpoint is the client of the connection.
    is_client: bool,
    /// Most recent round-trip time sample.
    latest_rtt: Duration,
    /// Exponentially weighted moving average of the round-trip time.
    smoothed_rtt: Duration,
    /// Mean deviation of the round-trip time.
    rttvar: Duration,
    /// Minimum round-trip time ever observed.
    min_rtt: Duration,
    /// Time when the first round-trip time sample has been obtained on the current path.
    first_rtt_sample: Option<Duration>,
    /// Maximum time by which the peer delays its acknowledgments in the application space.
    max_ack_delay: Duration,
    /// Number of times a probe timeout has fired without any acknowledgment being received.
    pto_count: u32,
    /// Time when [`Recovery::on_timeout`] must be called.
    timer: Option<Duration>,
    /// Maximum size in bytes of the UDP payloads sent on the connection.
    max_datagram_size: u64,
    /// Sum of the sizes of the packets in flight.
    bytes_in_flight: u64,
    /// Maximum value of `bytes_in_flight` at which new packets can be sent.
    congestion_window: u64,
    /// Time when the current recovery period has started, if any. Packets sent before this
    /// moment don't influence the congestion window.
    recovery_start_time: Option<Duration>,
    /// Slow start threshold.
    ssthresh: u64,
    /// Incremented every time the network path changes. Packets sent with a previous value
    /// don't influence the round-trip time estimation and the congestion window.
    path_epoch: u64,
    /// State of the validation of ECN on the current path.
    ecn: EcnState,
    /// Number of packets that have been sent with an ECN marking on the current path.
    ecn_marked_sent: u64,
    /// Number of packets with an ECN marking that have been declared lost on the current path.
    ecn_marked_lost: u64,
    /// See [`Status`].
    status: Status,
}

/// State of the connection that influences loss detection.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Status {
    /// `true` if the keys of the handshake level are available.
    pub handshake_keys_available: bool,
    /// `true` if the handshake is confirmed.
    pub handshake_confirmed: bool,
    /// `true` if the local endpoint can't send anything until it receives something, as it
    /// hasn't validated the address of its peer yet.
    pub amplification_limited: bool,
    /// `true` if the latest attempt at sending data wasn't limited by the congestion window.
    pub application_limited: bool,
}

/// See [`Recovery::spaces`].
struct Space<T> {
    /// Packets that have been sent and are neither acknowledged nor declared lost, by packet
    /// number.
    sent: BTreeMap<u64, SentPacket<T>>,
    /// Largest packet number ever sent.
    largest_sent: Option<u64>,
    /// Largest packet number acknowledged by the peer.
    largest_acked: Option<u64>,
    /// Time when the most recent ack-eliciting packet has been sent.
    time_of_last_ack_eliciting_packet: Option<Duration>,
    /// Time when the next packet of `sent` must be declared lost.
    loss_time: Option<Duration>,
    /// Number of ack-eliciting packets in `sent`.
    num_ack_eliciting_in_flight: usize,
    /// `true` if an acknowledgment has ever been received.
    ack_received: bool,
    /// Largest ECN counts reported by the peer.
    ecn_counts: [u64; 3],
}

/// See [`Space::sent`].
struct SentPacket<T> {
    /// Time when the packet has been sent.
    time_sent: Duration,
    /// Size in bytes of the packet. Zero if the packet doesn't count towards the bytes in
    /// flight, which is the case if it contains only `ACK` frames.
    size: u64,
    /// `true` if the peer must acknowledge the packet.
    ack_eliciting: bool,
    /// `true` if the packet has been sent with an ECN marking.
    ecn_marked: bool,
    /// Value of [`Recovery::path_epoch`] when the packet has been sent.
    path_epoch: u64,
    /// Opaque value chosen by the user.
    content: T,
}

/// See [`Recovery::ecn`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum EcnState {
    /// Packets are marked, and the peer hasn't correctly reported any marking yet.
    Testing,
    /// Packets are marked, and the peer correctly reports the markings.
    Capable,
    /// Either the path or the peer doesn't support ECN. Packets aren't marked.
    Failed,
}

/// Error returned by [`Recovery::on_ack_received`] if the peer acknowledges a packet that has
/// never been sent.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct InvalidAck;

impl<T> Recovery<T> {
    /// Initializes the state of a new connection.
    ///
    /// `max_datagram_size` is the maximum size in bytes of the UDP payloads that are going to
    /// be sent.
    pub fn new(is_client: bool, max_datagram_size: u64) -> Self {
        Recovery {
            spaces: [(); 3].map(|()| Space {
                sent: BTreeMap::new(),
                largest_sent: None,
                largest_acked: None,
                time_of_last_ack_eliciting_packet: None,
                loss_time: None,
                num_ack_eliciting_in_flight: 0,
                ack_received: false,
                ecn_counts: [0; 3],
            }),
            is_client,
            latest_rtt: Duration::ZERO,
            smoothed_rtt: Duration::from_millis(333),
            rttvar: Duration::from_micros(166_500),
            min_rtt: Duration::ZERO,
            first_rtt_sample: None,
            max_ack_delay: Duration::from_millis(25),
            pto_count: 0,
            timer: None,
            max_datagram_size,
            bytes_in_flight: 0,
            congestion_window: (10 * max_datagram_size).min((2 * max_datagram_size).max(14720)),
            recovery_start_time: None,
            ssthresh: u64::MAX,
            path_epoch: 0,
            ecn: EcnState::Testing,
            ecn_marked_sent: 0,
            ecn_marked_lost: 0,
            status: Status {
                handshake_keys_available: false,
                handshake_confirmed: false,
                amplification_limited: false,
                application_limited: false,
            },
        }
    }

    /// Returns the time when [`Recovery::on_timeout`] must be called, if any.
    #[inline]
    pub fn timeout(&self) -> Option<Duration> {
        self.timer
    }

    /// Returns the number of bytes of ack-eliciting packets that the congestion controller
    /// allows sending.
    #[inline]
    pub fn available_window(&self) -> u64 {
        self.congestion_window.saturating_sub(self.bytes_in_flight)
    }

    /// Returns `true` if packets should be sent with the `ECT(0)` marking.
    #[inline]
    pub fn ecn_enabled(&self) -> bool {
        !matches!(self.ecn, EcnState::Failed)
    }

    /// Returns the largest packet number of the given space that the peer has acknowledged.
    #[inline]
    pub fn largest_acked(&self, level: Level) -> Option<u64> {
        self.spaces[level.index()].largest_acked
    }

    /// Returns the current probe timeout, without any exponential backoff. This is the time
    /// that an endpoint is expected to wait for an acknowledgment after sending a packet in
    /// the application space.
    pub fn probe_timeout(&self) -> Duration {
        self.smoothed_rtt + (4 * self.rttvar).max(Duration::from_millis(1)) + self.max_ack_delay
    }

    /// Returns the content of the packets of the given space that are neither acknowledged nor
    /// declared lost, by ascending packet number.
    #[inline]
    pub fn unacked_ascending(&self, level: Level) -> impl Iterator<Item = &T> {
        self.spaces[level.index()]
            .sent
            .values()
            .map(|packet| &packet.content)
    }

    /// Sets the maximum time by which the peer delays its acknowledgments in the application
    /// space.
    #[inline]
    pub fn set_max_ack_delay(&mut self, max_ack_delay: Duration) {
        self.max_ack_delay = max_ack_delay;
    }

    /// Updates the state of the connection that influences loss detection.
    pub fn set_status(&mut self, now: Duration, status: Status) {
        let timer_outdated = self.status.handshake_keys_available
            != status.handshake_keys_available
            || self.status.handshake_confirmed != status.handshake_confirmed
            || self.status.amplification_limited != status.amplification_limited;
        self.status = status;
        if timer_outdated {
            self.update_timer(now);
        }
    }

    /// Must be called when a packet has been sent.
    ///
    /// `size` is the size in bytes of the packet, including its header and authentication tag.
    /// `ack_eliciting` must be `true` if the packet contains frames other than `ACK`,
    /// `PADDING`, and `CONNECTION_CLOSE`. `in_flight` must be `true` if the packet is
    /// ack-eliciting or contains `PADDING` frames. `ecn_marked` must be `true` if the datagram
    /// that contains the packet is sent with the `ECT(0)` marking.
    ///
    /// # Panic
    ///
    /// Panics if `packet_number` isn't strictly superior to the packet numbers previously sent
    /// in the same space.
    #[expect(clippy::too_many_arguments)]
    pub fn on_packet_sent(
        &mut self,
        now: Duration,
        level: Level,
        packet_number: u64,
        size: u64,
        ack_eliciting: bool,
        in_flight: bool,
        ecn_marked: bool,
        content: T,
    ) {
        let space = &mut self.spaces[level.index()];
        assert!(space.largest_sent.is_none_or(|l| l < packet_number));
        space.largest_sent = Some(packet_number);
        space.sent.insert(
            packet_number,
            SentPacket {
                time_sent: now,
                size: if in_flight { size } else { 0 },
                ack_eliciting,
                ecn_marked,
                path_epoch: self.path_epoch,
                content,
            },
        );
        if ecn_marked {
            self.ecn_marked_sent += 1;
        }
        if in_flight {
            self.bytes_in_flight += size;
        }
        if ack_eliciting {
            space.num_ack_eliciting_in_flight += 1;
            space.time_of_last_ack_eliciting_packet = Some(now);
            self.update_timer(now);
        }
    }

    /// Must be called when an `ACK` frame has been received.
    ///
    /// `ranges_descending` is the list of ranges of packet numbers that the frame acknowledges,
    /// by descending packet numbers. The ranges must not be empty and must not overlap.
    /// `ack_delay` is the delay found in the frame. `ecn_counts` is the ECN counts found in the
    /// frame, if any.
    ///
    /// The content of the packets that are newly acknowledged is pushed to `acked`, and the
    /// content of the packets that are now considered lost is pushed to `lost`.
    ///
    /// # Panic
    ///
    /// Panics if `ranges_descending` is empty.
    #[expect(clippy::too_many_arguments)]
    pub fn on_ack_received(
        &mut self,
        now: Duration,
        level: Level,
        ranges_descending: impl Iterator<Item = Range<u64>>,
        ack_delay: Duration,
        ecn_counts: Option<[u64; 3]>,
        acked: &mut Vec<T>,
        lost: &mut Vec<T>,
    ) -> Result<(), InvalidAck> {
        let space = &mut self.spaces[level.index()];

        let mut largest = None;
        let mut newly_acked = Vec::new();
        for range in ranges_descending {
            if largest.is_none() {
                largest = Some(range.end - 1);
                if space.largest_sent.is_none_or(|sent| sent < range.end - 1) {
                    return Err(InvalidAck);
                }
            }
            let packet_numbers = space
                .sent
                .range(range)
                .map(|(packet_number, _)| *packet_number)
                .rev()
                .collect::<Vec<_>>();
            for packet_number in packet_numbers {
                let Some(packet) = space.sent.remove(&packet_number) else {
                    unreachable!()
                };
                newly_acked.push((packet_number, packet));
            }
        }
        let Some(largest) = largest else { panic!() };

        space.ack_received = true;
        let largest_acked_increased = space.largest_acked.is_none_or(|l| l < largest);
        if largest_acked_increased {
            space.largest_acked = Some(largest);
        }
        // `newly_acked` is ordered by descending packet number.
        let Some((newest_packet_number, newest_packet)) = newly_acked.first() else {
            return Ok(());
        };

        // Update the estimation of the round-trip time.
        if *newest_packet_number == largest
            && newest_packet.path_epoch == self.path_epoch
            && newly_acked.iter().any(|(_, packet)| packet.ack_eliciting)
        {
            self.latest_rtt = now.saturating_sub(newest_packet.time_sent);
            if self.first_rtt_sample.is_none() {
                self.first_rtt_sample = Some(now);
                self.min_rtt = self.latest_rtt;
                self.smoothed_rtt = self.latest_rtt;
                self.rttvar = self.latest_rtt / 2;
            } else {
                self.min_rtt = self.min_rtt.min(self.latest_rtt);
                let ack_delay = if self.status.handshake_confirmed {
                    ack_delay.min(self.max_ack_delay)
                } else {
                    ack_delay
                };
                let adjusted_rtt = if self.latest_rtt >= self.min_rtt + ack_delay {
                    self.latest_rtt - ack_delay
                } else {
                    self.latest_rtt
                };
                self.rttvar = (3 * self.rttvar + self.smoothed_rtt.abs_diff(adjusted_rtt)) / 4;
                self.smoothed_rtt = (7 * self.smoothed_rtt + adjusted_rtt) / 8;
            }
        }

        // Validate the ECN counts, and detect whether the network signals a congestion.
        let num_marked_acked = newly_acked
            .iter()
            .filter(|(_, packet)| packet.ecn_marked && packet.path_epoch == self.path_epoch)
            .count();
        let mut ecn_congestion = false;
        if !matches!(self.ecn, EcnState::Failed) && largest_acked_increased {
            if let Some([ect0, ect1, ce]) = ecn_counts {
                let [old_ect0, old_ect1, old_ce] = space.ecn_counts;
                let newly_reported = ect0
                    .checked_sub(old_ect0)
                    .zip(ce.checked_sub(old_ce))
                    .and_then(|(ect0, ce)| ect0.checked_add(ce));
                // The local endpoint only ever uses the `ECT(0)` marking.
                if ect1 != old_ect1
                    || ect0
                        .checked_add(ce)
                        .is_none_or(|sum| sum > self.ecn_marked_sent)
                    || newly_reported.is_none_or(|reported| {
                        u64::try_from(num_marked_acked).is_ok_and(|acked| reported < acked)
                    })
                {
                    self.ecn = EcnState::Failed;
                } else {
                    ecn_congestion = ce > old_ce;
                    space.ecn_counts = [ect0, ect1, ce];
                    if num_marked_acked != 0 {
                        self.ecn = EcnState::Capable;
                    }
                }
            } else if num_marked_acked != 0 {
                self.ecn = EcnState::Failed;
            }
        }
        if ecn_congestion {
            self.on_congestion_event(now, newest_packet.time_sent);
        }

        self.detect_lost_packets(now, level, lost);

        // Update the congestion window.
        for (_, packet) in newly_acked {
            self.bytes_in_flight -= packet.size;
            if packet.ack_eliciting {
                self.spaces[level.index()].num_ack_eliciting_in_flight -= 1;
            }
            if packet.size != 0
                && packet.path_epoch == self.path_epoch
                && !self.status.application_limited
                && self
                    .recovery_start_time
                    .is_none_or(|start| packet.time_sent > start)
            {
                if self.congestion_window < self.ssthresh {
                    self.congestion_window += packet.size;
                } else {
                    self.congestion_window +=
                        self.max_datagram_size * packet.size / self.congestion_window;
                }
            }
            acked.push(packet.content);
        }

        // The client can't know whether the server is still limited in what it can send until
        // the server proves that it has received a packet that only the client could have sent.
        if !self.is_client
            || self.status.handshake_confirmed
            || self.spaces[Level::Handshake.index()].ack_received
        {
            self.pto_count = 0;
        }
        self.update_timer(now);
        Ok(())
    }

    /// Must be called when the time returned by [`Recovery::timeout`] is reached. Has no effect
    /// if this time isn't reached yet.
    ///
    /// The content of the packets that are now considered lost is pushed to `lost`.
    ///
    /// If `Some` is returned, the user must send one or two ack-eliciting packets in the given
    /// space as soon as possible, even if the congestion window doesn't permit it. These
    /// packets should preferably contain data that hasn't been acknowledged yet.
    pub fn on_timeout(&mut self, now: Duration, lost: &mut Vec<T>) -> Option<Level> {
        if self.timer.is_none_or(|timer| timer > now) {
            return None;
        }

        let earliest_loss = [Level::Initial, Level::Handshake, Level::Application]
            .into_iter()
            .filter_map(|level| Some((self.spaces[level.index()].loss_time?, level)))
            .min_by_key(|(loss_time, _)| *loss_time);
        if let Some((_, level)) = earliest_loss {
            self.detect_lost_packets(now, level, lost);
            self.update_timer(now);
            return None;
        }

        let probe_level = match self.earliest_probe_timeout() {
            Some((_, level)) => level,
            // The client sends a packet in order to unblock the server, in case the latter
            // isn't allowed to send anything due to not having validated the address of the
            // client.
            None if self.status.handshake_keys_available => Level::Handshake,
            None => Level::Initial,
        };
        self.pto_count += 1;
        self.update_timer(now);
        Some(probe_level)
    }

    /// Forgets all the packets sent in the given space, without considering them lost. Must be
    /// called when the keys of the space are discarded, or when a retry packet is received.
    pub fn reset_space(&mut self, now: Duration, level: Level) {
        let space = &mut self.spaces[level.index()];
        for packet in core::mem::take(&mut space.sent).into_values() {
            self.bytes_in_flight -= packet.size;
        }
        space.num_ack_eliciting_in_flight = 0;
        space.time_of_last_ack_eliciting_packet = None;
        space.loss_time = None;
        self.pto_count = 0;
        self.update_timer(now);
    }

    /// Must be called when the network path between the two endpoints changes. Resets the
    /// estimation of the round-trip time and the congestion window to their initial values.
    pub fn on_path_change(&mut self, now: Duration) {
        self.path_epoch += 1;
        self.smoothed_rtt = Duration::from_millis(333);
        self.rttvar = Duration::from_micros(166_500);
        self.first_rtt_sample = None;
        self.congestion_window =
            (10 * self.max_datagram_size).min((2 * self.max_datagram_size).max(14720));
        self.recovery_start_time = None;
        self.ssthresh = u64::MAX;
        self.ecn = EcnState::Testing;
        self.ecn_marked_sent = 0;
        self.ecn_marked_lost = 0;
        for space in &mut self.spaces {
            space.ecn_counts = [0; 3];
        }
        self.pto_count = 0;
        self.update_timer(now);
    }

    /// Removes from the given space the packets that are considered lost, pushes their content
    /// to `lost`, and updates the congestion window accordingly.
    fn detect_lost_packets(&mut self, now: Duration, level: Level, lost: &mut Vec<T>) {
        let persistent_congestion_duration = self.probe_timeout() * 3;
        let space = &mut self.spaces[level.index()];
        space.loss_time = None;
        let Some(largest_acked) = space.largest_acked else {
            return;
        };
        let loss_delay =
            (self.latest_rtt.max(self.smoothed_rtt) * 9 / 8).max(Duration::from_millis(1));

        let mut lost_packet_numbers = Vec::new();
        for (packet_number, packet) in space.sent.range(..=largest_acked) {
            if packet.time_sent + loss_delay <= now || largest_acked >= *packet_number + 3 {
                lost_packet_numbers.push(*packet_number);
            } else {
                let packet_loss_time = packet.time_sent + loss_delay;
                if space.loss_time.is_none_or(|time| time > packet_loss_time) {
                    space.loss_time = Some(packet_loss_time);
                }
            }
        }

        // Time when the most recent lost packet of the current path that counts towards the
        // bytes in flight has been sent.
        let mut latest_loss = None::<Duration>;
        // Range of sending times of the group of consecutive ack-eliciting lost packets being
        // iterated.
        let mut consecutive_losses = None::<(u64, Duration, Duration)>;
        let mut persistent_congestion = false;
        for packet_number in lost_packet_numbers {
            let Some(packet) = space.sent.remove(&packet_number) else {
                unreachable!()
            };
            self.bytes_in_flight -= packet.size;
            if packet.ack_eliciting {
                space.num_ack_eliciting_in_flight -= 1;
            }
            if packet.path_epoch == self.path_epoch {
                if packet.ecn_marked {
                    self.ecn_marked_lost += 1;
                }
                if packet.size != 0 && latest_loss.is_none_or(|time| time < packet.time_sent) {
                    latest_loss = Some(packet.time_sent);
                }
                // Only the packets sent after the first round-trip time sample count towards
                // establishing a persistent congestion.
                if packet.ack_eliciting
                    && self
                        .first_rtt_sample
                        .is_some_and(|sample| packet.time_sent > sample)
                {
                    let first_time = match consecutive_losses {
                        Some((previous, first_time, _)) if previous + 1 == packet_number => {
                            first_time
                        }
                        _ => packet.time_sent,
                    };
                    consecutive_losses = Some((packet_number, first_time, packet.time_sent));
                    persistent_congestion |= packet.time_sent.saturating_sub(first_time)
                        > persistent_congestion_duration;
                }
            }
            lost.push(packet.content);
        }

        // If none of the first marked packets has reached the peer, the path likely drops
        // packets that have an ECN marking.
        if matches!(self.ecn, EcnState::Testing)
            && self.ecn_marked_lost >= 10
            && self.ecn_marked_lost == self.ecn_marked_sent
        {
            self.ecn = EcnState::Failed;
        }

        if let Some(latest_loss) = latest_loss {
            self.on_congestion_event(now, latest_loss);
        }
        if persistent_congestion {
            self.congestion_window = 2 * self.max_datagram_size;
            self.recovery_start_time = None;
        }
    }

    /// Reduces the congestion window, unless the congestion has been detected through a packet
    /// sent at `time_sent` that predates the current recovery period.
    fn on_congestion_event(&mut self, now: Duration, time_sent: Duration) {
        if self
            .recovery_start_time
            .is_some_and(|start| time_sent <= start)
        {
            return;
        }
        self.recovery_start_time = Some(now);
        self.ssthresh = self.congestion_window / 2;
        self.congestion_window = self.ssthresh.max(2 * self.max_datagram_size);
    }

    /// Returns the earliest time at which the probe timeout of a space fires, and the space in
    /// question. Returns `None` if no ack-eliciting packet is in flight.
    fn earliest_probe_timeout(&self) -> Option<(Duration, Level)> {
        let backoff = 1u32.checked_shl(self.pto_count).unwrap_or(u32::MAX);
        let base = self.smoothed_rtt + (4 * self.rttvar).max(Duration::from_millis(1));
        let mut earliest = None::<(Duration, Level)>;
        for level in [Level::Initial, Level::Handshake, Level::Application] {
            let space = &self.spaces[level.index()];
            let Some(last_sent) = space
                .time_of_last_ack_eliciting_packet
                .filter(|_| space.num_ack_eliciting_in_flight != 0)
            else {
                continue;
            };
            let duration = if let Level::Application = level {
                // Packets of the application space aren't probed until the handshake is
                // confirmed, as the peer might not be able to read them yet.
                if !self.status.handshake_confirmed {
                    continue;
                }
                base + self.max_ack_delay
            } else {
                base
            };
            let timeout = last_sent.saturating_add(duration.saturating_mul(backoff));
            if earliest.is_none_or(|(earliest, _)| timeout < earliest) {
                earliest = Some((timeout, level));
            }
        }
        earliest
    }

    /// Recomputes [`Recovery::timer`].
    fn update_timer(&mut self, now: Duration) {
        let earliest_loss = self.spaces.iter().filter_map(|space| space.loss_time).min();
        self.timer = if let Some(earliest_loss) = earliest_loss {
            Some(earliest_loss)
        } else if self.status.amplification_limited {
            None
        } else if let Some((timeout, _)) = self.earliest_probe_timeout() {
            Some(timeout)
        } else if self.is_client
            && !self.status.handshake_confirmed
            && !self.spaces[Level::Handshake.index()].ack_received
        {
            // The server might be waiting for more data from the client before being allowed
            // to send anything.
            let backoff = 1u32.checked_shl(self.pto_count).unwrap_or(u32::MAX);
            let base = self.smoothed_rtt + (4 * self.rttvar).max(Duration::from_millis(1));
            Some(now.saturating_add(base.saturating_mul(backoff)))
        } else {
            None
        };
    }
}
