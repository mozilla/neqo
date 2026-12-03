// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

// Stream management for a connection.
use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::BTreeMap,
    num::NonZeroUsize,
    rc::Rc,
    time::{Duration, Instant},
};

use enumset::EnumSet;
use neqo_common::{Buffer, Role};
use tracing::{debug, trace};

use crate::{
    AppError, ConnectionEvents, Error, Res,
    fc::{LocalStreamLimits, ReceiverFlowControl, RemoteStreamLimits, SenderFlowControl},
    frame::Frame,
    packet,
    recovery::{self, StreamRecoveryToken},
    recv_stream::{self, RecvStream, RecvStreams},
    send_stream::{SendStream, SendStreams, TransmissionPriority},
    stats::{FrameStats, Stats},
    stream_id::{MAX_STREAMS_LIMIT, StreamId, StreamType},
    tparams::{
        TransportParameterId::{
            InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
            InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni, ResetStreamAt,
        },
        TransportParametersHandler,
    },
};

pub type SendOrder = i64;

/// Identifier for a send group, unique within a connection.
///
/// A newtype around `u64` rather than a bare alias, so a raw integer (or a `SendOrder`)
/// cannot be passed where a send-group id is expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SendGroupId(u64);

impl SendGroupId {
    /// Creates a new `SendGroupId`. Note: `0` is reserved as a sentinel
    /// (`NULL_GROUP_ID`) and will be rejected
    /// by [`SendStreams::set_sendgroup`](crate::send_stream::SendStreams::set_sendgroup).
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The underlying integer, e.g. for wire encoding.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Sentinel for the null sendGroup: ungrouped fair streams in
/// [`SendStreams`], datagrams with no group assigned in `DatagramQueue`.
/// Real `SendGroupId` values start at 1 (see `neqo-http3`'s `send_group.rs`),
/// so 0 is safe as a shared sentinel. Rejected by
/// [`SendStreams::set_sendgroup`](crate::send_stream::SendStreams::set_sendgroup).
pub(crate) const NULL_GROUP_ID: SendGroupId = SendGroupId::new(0);

#[derive(Copy, Clone, Eq, PartialEq)]
pub struct StreamOrder {
    pub sendorder: Option<SendOrder>,
}

// We want highest to lowest, with None being higher than any value
impl Ord for StreamOrder {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.sendorder.is_some() && other.sendorder.is_some() {
            // We want reverse order (high to low) when both values are specified.
            other.sendorder.cmp(&self.sendorder)
        } else {
            self.sendorder.cmp(&other.sendorder)
        }
    }
}

impl PartialOrd for StreamOrder {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub struct Streams {
    role: Role,
    tps: Rc<RefCell<TransportParametersHandler>>,
    events: ConnectionEvents,
    sender_fc: Rc<RefCell<SenderFlowControl<()>>>,
    receiver_fc: Rc<RefCell<ReceiverFlowControl<()>>>,
    remote_stream_limits: RemoteStreamLimits,
    // Disjoint half-open ranges of remote uni ordinals below the high-water mark
    // not yet explicitly referenced by the peer. Local operations can give an ID
    // in a gap receive state, but it cannot retire before a peer FIN or reset.
    implicit_uni: BTreeMap<u64, u64>,
    local_stream_limits: LocalStreamLimits,
    send: SendStreams,
    recv: RecvStreams,
}

impl Streams {
    pub fn new(
        tps: Rc<RefCell<TransportParametersHandler>>,
        role: Role,
        events: ConnectionEvents,
    ) -> Self {
        let limit_bidi = tps.borrow().local().get_integer(InitialMaxStreamsBidi);
        let limit_uni = tps.borrow().local().get_integer(InitialMaxStreamsUni);
        let max_data = tps.borrow().local().get_integer(InitialMaxData);
        Self {
            role,
            tps,
            events,
            sender_fc: Rc::new(RefCell::new(SenderFlowControl::new((), 0))),
            receiver_fc: Rc::new(RefCell::new(ReceiverFlowControl::new((), max_data))),
            remote_stream_limits: RemoteStreamLimits::new(limit_bidi, limit_uni, role),
            implicit_uni: BTreeMap::new(),
            local_stream_limits: LocalStreamLimits::new(role),
            send: SendStreams::default(),
            recv: RecvStreams::new(role),
        }
    }

    #[must_use]
    pub fn is_stream_id_allowed(&self, stream_id: StreamId) -> bool {
        self.remote_stream_limits[stream_id.stream_type()].is_allowed(stream_id)
    }

    pub fn zero_rtt_rejected(&mut self) {
        self.clear_streams();
        // Rejected data does not count against the new 1-RTT flow-control limit.
        *self.sender_fc.borrow_mut() = SenderFlowControl::new((), 0);
        // `set_remote_max_streams` may have raised these above the configured transport
        // parameter; they are never reduced.
        debug_assert!(
            self.remote_stream_limits[StreamType::BiDi].max_active()
                >= self.tps.borrow().local().get_integer(InitialMaxStreamsBidi)
        );
        debug_assert!(
            self.remote_stream_limits[StreamType::UniDi].max_active()
                >= self.tps.borrow().local().get_integer(InitialMaxStreamsUni)
        );
        self.local_stream_limits = LocalStreamLimits::new(self.role);
    }

    /// # Errors
    /// When the frame is invalid.
    #[expect(clippy::too_many_lines, reason = "Yep, but it's a nice big match.")]
    pub fn input_frame(&mut self, frame: &Frame, stats: &mut FrameStats) -> Res<()> {
        match frame {
            Frame::ResetStream {
                stream_id,
                application_error_code,
                final_size,
            } => {
                stats.reset_stream += 1;
                // Terminate connection with STREAM_STATE_ERROR if send-only
                // stream (-transport 19.4)
                if stream_id.is_send_only(self.role) {
                    return Err(Error::StreamState);
                }
                if self.obtain_stream(*stream_id)?.1.is_some() {
                    // A plain RESET_STREAM is a reliable reset with `reliable_size == 0`.
                    self.recv
                        .reset(*stream_id, *application_error_code, *final_size, 0)?;
                }
            }
            Frame::ResetStreamAt {
                stream_id,
                application_error_code,
                final_size,
                reliable_size,
            } => {
                stats.reset_stream_at += 1;
                // We must have advertised support to legitimately receive this frame.
                if !self.tps.borrow().local().get_empty(ResetStreamAt) {
                    return Err(Error::ProtocolViolation);
                }
                if stream_id.is_send_only(self.role) {
                    return Err(Error::StreamState);
                }
                if self.obtain_stream(*stream_id)?.1.is_some() {
                    self.recv.reset(
                        *stream_id,
                        *application_error_code,
                        *final_size,
                        *reliable_size,
                    )?;
                }
            }
            Frame::StopSending {
                stream_id,
                application_error_code,
            } => {
                stats.stop_sending += 1;
                // Terminate connection with STREAM_STATE_ERROR if receive-only
                // stream (-transport 19.5)
                if stream_id.is_recv_only(self.role) {
                    return Err(Error::StreamState);
                }
                self.events
                    .send_stream_stop_sending(*stream_id, *application_error_code);
                if let (Some(ss), _) = self.obtain_stream(*stream_id)? {
                    // The peer has no interest in this data, so drop any commitment and send a
                    // plain RESET_STREAM rather than reliably delivering the committed prefix.
                    ss.drop_commitment();
                    ss.reset(*application_error_code);
                }
            }
            Frame::Stream {
                fin,
                stream_id,
                offset,
                data,
                ..
            } => {
                stats.stream += 1;
                // Terminate connection with STREAM_STATE_ERROR if send-only
                // stream (-transport 19.8)
                if stream_id.is_send_only(self.role) {
                    return Err(Error::StreamState);
                }
                if let (_, Some(rs)) = self.obtain_stream(*stream_id)? {
                    rs.inbound_stream_frame(*fin, *offset, data)?;
                }
            }
            Frame::MaxData { maximum_data } => {
                stats.max_data += 1;
                self.handle_max_data(*maximum_data);
            }
            Frame::MaxStreamData {
                stream_id,
                maximum_stream_data,
            } => {
                trace!(
                    "Stream {} Received MaxStreamData {}",
                    *stream_id, *maximum_stream_data
                );
                stats.max_stream_data += 1;
                // Terminate connection with STREAM_STATE_ERROR if receive-only
                // stream (-transport 19.10)
                if stream_id.is_recv_only(self.role) {
                    return Err(Error::StreamState);
                }
                if let (Some(ss), _) = self.obtain_stream(*stream_id)? {
                    ss.set_max_stream_data(*maximum_stream_data);
                }
            }
            Frame::MaxStreams {
                stream_type,
                maximum_streams,
            } => {
                stats.max_streams += 1;
                self.handle_max_streams(*stream_type, *maximum_streams);
            }
            Frame::DataBlocked { data_limit } => {
                debug!("Received DataBlocked with data limit {data_limit}");
                stats.data_blocked += 1;
                self.handle_data_blocked();
            }
            Frame::StreamDataBlocked { stream_id, .. } => {
                trace!("Received StreamDataBlocked");
                stats.stream_data_blocked += 1;
                // Terminate connection with STREAM_STATE_ERROR if send-only
                // stream (-transport 19.13)
                if stream_id.is_send_only(self.role) {
                    return Err(Error::StreamState);
                }

                if let (_, Some(rs)) = self.obtain_stream(*stream_id)? {
                    rs.send_flowc_update();
                }
            }
            Frame::StreamsBlocked { .. } => {
                stats.streams_blocked += 1;
                // We send an update every time we retire a stream. There is no need to
                // trigger flow updates here.
            }
            _ => return Err(Error::Internal), // This is not a stream frame.
        }
        Ok(())
    }

    pub fn write_maintenance_frames<B: Buffer>(
        &mut self,
        builder: &mut packet::Builder<B>,
        tokens: &mut recovery::Tokens,
        stats: &mut FrameStats,
        now: Instant,
        rtt: Duration,
    ) {
        // Send `DATA_BLOCKED` as necessary.
        self.sender_fc
            .borrow_mut()
            .write_frames(builder, tokens, stats);
        if builder.is_full() {
            return;
        }

        // Send `MAX_DATA` as necessary.
        self.receiver_fc
            .borrow_mut()
            .write_frames(builder, tokens, stats, now, rtt);
        if builder.is_full() {
            return;
        }

        self.recv.write_frames(builder, tokens, stats, now, rtt);

        self.remote_stream_limits[StreamType::BiDi].write_frames(builder, tokens, stats);
        if builder.is_full() {
            return;
        }
        self.remote_stream_limits[StreamType::UniDi].write_frames(builder, tokens, stats);
        if builder.is_full() {
            return;
        }

        self.local_stream_limits[StreamType::BiDi].write_frames(builder, tokens, stats);
        if builder.is_full() {
            return;
        }

        self.local_stream_limits[StreamType::UniDi].write_frames(builder, tokens, stats);
    }

    /// Write send stream frames at `priority`, if it is in `active`.
    pub fn write_frames<B: Buffer>(
        &mut self,
        priority: TransmissionPriority,
        active: EnumSet<TransmissionPriority>,
        builder: &mut packet::Builder<B>,
        tokens: &mut recovery::Tokens,
        stats: &mut FrameStats,
    ) {
        if active.contains(priority) {
            self.send.write_frames(priority, builder, tokens, stats);
        }
    }

    /// See [`SendStreams::priorities`].
    pub(crate) fn send_priorities(&self) -> EnumSet<TransmissionPriority> {
        self.send.priorities()
    }

    pub fn lost(&mut self, token: &StreamRecoveryToken) {
        match token {
            StreamRecoveryToken::Stream(st) => self.send.lost(st),
            StreamRecoveryToken::ResetStream { stream_id } => self.send.reset_lost(*stream_id),
            StreamRecoveryToken::StreamDataBlocked { stream_id, limit } => {
                self.send.blocked_lost(*stream_id, *limit);
            }
            StreamRecoveryToken::MaxStreamData {
                stream_id,
                max_data,
            } => {
                if let Ok(rs) = self.recv.get_mut(*stream_id) {
                    rs.max_stream_data_lost(*max_data);
                }
            }
            StreamRecoveryToken::StopSending { stream_id } => {
                if let Ok(rs) = self.recv.get_mut(*stream_id) {
                    rs.stop_sending_lost();
                }
            }
            StreamRecoveryToken::StreamsBlocked { stream_type, limit } => {
                self.local_stream_limits[*stream_type].frame_lost(*limit);
            }
            StreamRecoveryToken::MaxStreams {
                stream_type,
                max_streams,
            } => {
                self.remote_stream_limits[*stream_type].frame_lost(*max_streams);
            }
            StreamRecoveryToken::DataBlocked(limit) => {
                self.sender_fc.borrow_mut().frame_lost(*limit);
            }
            StreamRecoveryToken::MaxData(maximum_data) => {
                self.receiver_fc.borrow_mut().frame_lost(*maximum_data);
            }
        }
    }

    pub fn acked(&mut self, token: &StreamRecoveryToken) {
        match token {
            StreamRecoveryToken::Stream(st) => self.send.acked(st),
            StreamRecoveryToken::ResetStream { stream_id } => self.send.reset_acked(*stream_id),
            StreamRecoveryToken::StopSending { stream_id } => {
                self.recv.stop_sending_acked(*stream_id);
            }
            // We only worry when these are lost
            StreamRecoveryToken::DataBlocked(_)
            | StreamRecoveryToken::StreamDataBlocked { .. }
            | StreamRecoveryToken::MaxStreamData { .. }
            | StreamRecoveryToken::StreamsBlocked { .. }
            | StreamRecoveryToken::MaxStreams { .. }
            | StreamRecoveryToken::MaxData(_) => (),
        }
    }

    pub fn clear_streams(&mut self) {
        self.implicit_uni.clear();
        self.send.clear();
        self.recv.clear();
    }

    pub fn update_stats(&self, stats: &mut Stats) {
        stats.fc_max_active = self.receiver_fc.borrow().max_active();
    }

    /// # Errors
    /// When the stream does not exist or has no more data.
    ///
    /// # Returns
    /// `(bytes_read, fin)` where `fin` is `true` when the stream has ended.
    pub fn recv(&mut self, stream_id: StreamId, data: &mut [u8]) -> Res<(usize, bool)> {
        match self.recv.read(stream_id, data) {
            Err(Error::InvalidStreamId) if self.implicit_uni_range(stream_id).is_some() => {
                Ok((0, false))
            }
            result => result,
        }
    }

    /// # Errors
    /// When the stream does not exist.
    pub fn stop_sending(&mut self, stream_id: StreamId, err: AppError) -> Res<()> {
        self.ensure_local_recv_state(stream_id);
        self.recv.stop_sending(stream_id, err)
    }

    pub fn cleanup_closed_streams(&mut self) {
        // Remove ended send streams. If any were removed, bidi recv streams whose
        // send counterpart just disappeared may now be clearable too.
        self.recv.set_ended(self.send.remove_ended());

        let (removed_bidi, removed_uni) = self.recv.remove_ended(&self.send);

        // Send max_streams updates if we removed remote-initiated recv streams.
        // The updates will be send if any streams has been removed.
        self.remote_stream_limits[StreamType::BiDi].add_retired(removed_bidi);
        self.remote_stream_limits[StreamType::UniDi].add_retired(removed_uni);
    }

    fn insert_remote_recv(&mut self, id: StreamId, receive_limit: u64) {
        self.recv.insert(
            id,
            RecvStream::new(
                id,
                receive_limit,
                Rc::clone(&self.receiver_fc),
                self.events.clone(),
            ),
        );
    }

    fn insert_remote_uni(&mut self, id: StreamId) {
        let limit = self
            .tps
            .borrow()
            .local()
            .get_integer(InitialMaxStreamDataUni);
        self.insert_remote_recv(id, limit);
    }

    fn implicit_uni_range(&self, id: StreamId) -> Option<(u64, u64)> {
        if !id.is_recv_only(self.role) {
            return None;
        }
        let index = id.index();
        let (&start, &end) = self.implicit_uni.range(..=index).next_back()?;
        (index < end).then_some((start, end))
    }

    fn ensure_local_recv_state(&mut self, id: StreamId) {
        if self.recv.get_mut(id).is_err() && self.implicit_uni_range(id).is_some() {
            self.insert_remote_uni(id);
        }
    }

    fn ensure_created_if_remote(&mut self, stream_id: StreamId) -> Res<()> {
        if !stream_id.is_remote_initiated(self.role) {
            return Ok(());
        }

        if stream_id.is_uni() {
            if let Some(skipped) =
                self.remote_stream_limits[StreamType::UniDi].open_through(stream_id)?
            {
                if !skipped.is_empty() {
                    self.implicit_uni.insert(skipped.start, skipped.end);
                }
                self.insert_remote_uni(stream_id);
            } else if let Some((start, end)) = self.implicit_uni_range(stream_id) {
                let index = stream_id.index();
                if start < index {
                    // The left range keeps its key; only its end changes.
                    self.implicit_uni.insert(start, index);
                } else {
                    self.implicit_uni.remove(&start);
                }
                if index + 1 < end {
                    self.implicit_uni.insert(index + 1, end);
                }
                if self.recv.get_mut(stream_id).is_err() {
                    self.insert_remote_uni(stream_id);
                }
            } else {
                return Ok(());
            }
            self.events.new_stream(stream_id);
            return Ok(());
        }

        if !self.remote_stream_limits[StreamType::BiDi].is_new_stream(stream_id)? {
            return Ok(());
        }
        let recv_initial_max_stream_data = self
            .tps
            .borrow()
            .local()
            .get_integer(InitialMaxStreamDataBidiRemote);
        let send_initial_max_stream_data = self
            .tps
            .borrow()
            .remote()
            .get_integer(InitialMaxStreamDataBidiLocal);
        while self.remote_stream_limits[StreamType::BiDi].is_new_stream(stream_id)? {
            let next_stream_id = self.remote_stream_limits[StreamType::BiDi].take_stream_id();
            self.events.new_stream(next_stream_id);
            self.insert_remote_recv(next_stream_id, recv_initial_max_stream_data);
            self.send.insert(
                next_stream_id,
                SendStream::new(
                    next_stream_id,
                    send_initial_max_stream_data,
                    Rc::clone(&self.sender_fc),
                    self.events.clone(),
                ),
            );
        }
        Ok(())
    }

    /// Get or make a stream, and implicitly open additional streams as
    /// indicated by its stream id.
    /// # Errors
    /// When the stream cannot be created due to stream limits.
    /// When the stream is locally-initiated and has not existed.
    pub fn obtain_stream(
        &mut self,
        stream_id: StreamId,
    ) -> Res<(Option<&mut SendStream>, Option<&mut RecvStream>)> {
        self.ensure_created_if_remote(stream_id)?;
        let ss = self.send.get_mut(stream_id).ok();
        let rs = self.recv.get_mut(stream_id).ok();
        // If it is:
        // - neither a known send nor receive stream,
        // - and it must be locally initiated,
        // - and its index is larger than the local used stream limit,
        // then it is an illegal stream.
        if ss.is_none()
            && rs.is_none()
            && !stream_id.is_remote_initiated(self.role)
            && self.local_stream_limits[stream_id.stream_type()].used() <= stream_id.index()
        {
            return Err(Error::StreamState);
        }
        Ok((ss, rs))
    }

    /// # Errors
    /// When the stream does not exist.
    pub fn set_sendorder(&mut self, stream_id: StreamId, sendorder: Option<SendOrder>) -> Res<()> {
        self.send.set_sendorder(stream_id, sendorder)
    }

    /// # Errors
    /// When the stream does not exist.
    pub fn set_fairness(&mut self, stream_id: StreamId, fairness: bool) -> Res<()> {
        self.send.set_fairness(stream_id, fairness)
    }

    /// # Errors
    /// When the stream does not exist.
    pub fn set_sendgroup(&mut self, stream_id: StreamId, group_id: Option<SendGroupId>) -> Res<()> {
        self.send.set_sendgroup(stream_id, group_id)
    }

    /// # Errors
    /// When a stream cannot be created, which might be temporary.
    pub fn stream_create(&mut self, st: StreamType) -> Res<StreamId> {
        match self.local_stream_limits.take_stream_id(st) {
            None => Err(Error::StreamLimit),
            Some(new_id) => {
                let send_limit_tp = match st {
                    StreamType::UniDi => InitialMaxStreamDataUni,
                    StreamType::BiDi => InitialMaxStreamDataBidiRemote,
                };
                let send_limit = self.tps.borrow().remote().get_integer(send_limit_tp);
                let stream = SendStream::new(
                    new_id,
                    send_limit,
                    Rc::clone(&self.sender_fc),
                    self.events.clone(),
                );
                self.send.insert(new_id, stream);

                if st == StreamType::BiDi {
                    // From the local perspective, this is a local- originated BiDi stream. From the
                    // remote perspective, this is a remote-originated BiDi stream. Therefore, look
                    // at the local transport parameters for the
                    // INITIAL_MAX_STREAM_DATA_BIDI_LOCAL value to decide how
                    // much this endpoint will allow its peer to send.
                    let recv_initial_max_stream_data = self
                        .tps
                        .borrow()
                        .local()
                        .get_integer(InitialMaxStreamDataBidiLocal);

                    self.recv.insert(
                        new_id,
                        RecvStream::new(
                            new_id,
                            recv_initial_max_stream_data,
                            Rc::clone(&self.receiver_fc),
                            self.events.clone(),
                        ),
                    );
                }
                Ok(new_id)
            }
        }
    }

    /// See `Connection::set_remote_max_streams`.
    pub fn set_remote_max_streams(&mut self, stream_type: StreamType, max: u64) {
        let max = max.min(MAX_STREAMS_LIMIT);
        if max > self.remote_stream_limits[stream_type].max_active() {
            self.remote_stream_limits[stream_type].set_max_active(max);
        }
    }

    pub fn handle_max_data(&mut self, maximum_data: u64) {
        let previous_limit = self.sender_fc.borrow().available();
        let Some(current_limit) = self.sender_fc.borrow_mut().update(maximum_data) else {
            return;
        };

        self.send
            .maybe_emit_writable_events(previous_limit, current_limit);
    }

    pub fn handle_data_blocked(&self) {
        self.receiver_fc.borrow_mut().send_flowc_update();
    }

    pub fn set_initial_limits(&mut self) {
        _ = self.local_stream_limits[StreamType::BiDi].update(
            self.tps
                .borrow()
                .remote()
                .get_integer(InitialMaxStreamsBidi),
        );
        _ = self.local_stream_limits[StreamType::UniDi]
            .update(self.tps.borrow().remote().get_integer(InitialMaxStreamsUni));

        // As a client, there are two sets of initial limits for sending stream data.
        // If the second limit is higher and streams have been created, then
        // ensure that streams are not blocked on the lower limit.
        if self.role == Role::Client {
            self.send.update_initial_limit(self.tps.borrow().remote());
        }

        self.sender_fc
            .borrow_mut()
            .update(self.tps.borrow().remote().get_integer(InitialMaxData));

        if self.local_stream_limits[StreamType::BiDi].available() > 0 {
            self.events.send_stream_creatable(StreamType::BiDi);
        }
        if self.local_stream_limits[StreamType::UniDi].available() > 0 {
            self.events.send_stream_creatable(StreamType::UniDi);
        }
    }

    pub fn handle_max_streams(&mut self, stream_type: StreamType, maximum_streams: u64) {
        let increased = self.local_stream_limits[stream_type]
            .update(maximum_streams)
            .is_some();
        if increased {
            self.events.send_stream_creatable(stream_type);
        }
    }

    /// # Errors
    /// When the stream does not exist.
    pub fn get_send_stream_mut(&mut self, stream_id: StreamId) -> Res<&mut SendStream> {
        self.send.get_mut(stream_id)
    }

    pub(crate) fn set_writable_event_low_watermark(
        &mut self,
        stream_id: StreamId,
        watermark: NonZeroUsize,
    ) -> Res<()> {
        self.send
            .set_writable_event_low_watermark(stream_id, watermark)
    }

    /// # Errors
    /// When the stream does not exist.
    pub fn get_send_stream(&self, stream_id: StreamId) -> Res<&SendStream> {
        self.send.get(stream_id)
    }

    /// Returns the receive side, creating it on demand for an implicitly opened
    /// peer unidirectional stream. This does not queue a `NewStream` event.
    ///
    /// # Errors
    /// If the stream has no receive side, has not been opened, or has retired.
    pub fn get_recv_stream_mut(&mut self, stream_id: StreamId) -> Res<&mut RecvStream> {
        self.ensure_local_recv_state(stream_id);
        self.recv.get_mut(stream_id)
    }

    pub(crate) fn recv_stats(&mut self, stream_id: StreamId) -> Res<recv_stream::Stats> {
        if let Ok(stream) = self.recv.get_mut(stream_id) {
            return Ok(stream.stats());
        }
        self.implicit_uni_range(stream_id)
            .map(|_| recv_stream::Stats::new(0, 0))
            .ok_or(Error::InvalidStreamId)
    }

    /// # Errors
    /// When the stream does not exist.
    pub fn keep_alive(&mut self, stream_id: StreamId, keep: bool) -> Res<()> {
        match self.recv.keep_alive(stream_id, keep) {
            Err(Error::InvalidStreamId) if self.implicit_uni_range(stream_id).is_some() => {
                if keep {
                    self.insert_remote_uni(stream_id);
                    self.recv.keep_alive(stream_id, true)
                } else {
                    Ok(())
                }
            }
            result => result,
        }
    }

    #[must_use]
    pub fn need_keep_alive(&self) -> bool {
        self.recv.need_keep_alive()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test {
    use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

    use neqo_common::{Role, event::Provider as _};

    use super::Streams;
    use crate::{
        ConnectionEvent, ConnectionEvents, Error, StreamId, StreamType,
        frame::Frame,
        recovery::StreamRecoveryToken,
        stats::FrameStats,
        stream_id::MAX_STREAMS_LIMIT,
        tparams::{
            TransportParameterId::{InitialMaxStreamsUni, ResetStreamAt},
            TransportParametersHandler,
        },
        version,
    };

    fn with_uni_limit(role: Role, limit: u64) -> Streams {
        test_fixture::fixture_init();
        let mut tps = TransportParametersHandler::new(role, version::Config::default());
        tps.local_mut().set_integer(InitialMaxStreamsUni, limit);
        tps.local_mut().set_empty(ResetStreamAt);
        Streams::new(
            Rc::new(RefCell::new(tps)),
            role,
            ConnectionEvents::default(),
        )
    }

    #[test]
    fn remote_uni_gap_is_one_range() {
        for (role, last) in [Role::Client, Role::Server]
            .into_iter()
            .flat_map(|role| [1_000_000, MAX_STREAMS_LIMIT - 1].map(|last| (role, last)))
        {
            let mut streams = with_uni_limit(role, last + 1);
            let mut events = streams.events.clone();
            let first = StreamId::init(StreamType::UniDi, role.remote());
            let id = |index| StreamId::new(first.as_u64() + index * 4_u64);

            let mut stats = FrameStats::default();
            streams.input_frame(&blocked(id(last)), &mut stats).unwrap();
            assert!(events.events().eq([ConnectionEvent::NewStream {
                stream_id: id(last)
            }]));
            assert_eq!(streams.implicit_uni, BTreeMap::from([(0, last)]));
            assert!(streams.recv.get_mut(id(last)).is_ok());
            assert!(streams.recv.get_mut(first).is_err());
            let middle = last / 2;
            assert!(streams.recv.get_mut(id(middle)).is_err());
            for index in [middle, last - 1, 0] {
                streams
                    .input_frame(&blocked(id(index)), &mut stats)
                    .unwrap();
            }
            assert_eq!(
                streams.implicit_uni,
                BTreeMap::from([(1, middle), (middle + 1, last - 1)])
            );
            assert!(streams.recv.get_mut(id(middle)).is_ok());
            for _ in 0..2 {
                streams.input_frame(&reset(id(middle)), &mut stats).unwrap();
                streams.cleanup_closed_streams();
                assert!(streams.recv.get_mut(id(middle)).is_err());
                assert_eq!(streams.remote_stream_limits[StreamType::UniDi].retired(), 1);
            }
            streams.clear_streams();
            assert!(streams.implicit_uni.is_empty());
        }
    }

    fn fin(stream_id: StreamId) -> Frame<'static> {
        Frame::Stream {
            stream_id,
            offset: 0,
            fin: true,
            fill: false,
            data: b"",
        }
    }

    fn reset(stream_id: StreamId) -> Frame<'static> {
        Frame::ResetStream {
            stream_id,
            application_error_code: 3,
            final_size: 0,
        }
    }

    fn reliable_reset(stream_id: StreamId) -> Frame<'static> {
        Frame::ResetStreamAt {
            stream_id,
            application_error_code: 3,
            final_size: 0,
            reliable_size: 0,
        }
    }

    fn blocked(stream_id: StreamId) -> Frame<'static> {
        Frame::StreamDataBlocked {
            stream_id,
            stream_data_limit: 0,
        }
    }

    #[test]
    fn remote_uni_opening_frames() {
        let high = StreamId::new(31);
        let low = StreamId::new(11);
        let invalid = StreamId::new(35);
        for frame in [fin, reset, reliable_reset, blocked] {
            let mut streams = with_uni_limit(Role::Client, 8);
            let mut stats = FrameStats::default();
            for target in [high, low] {
                let gaps = streams.implicit_uni.clone();
                let new = streams.remote_stream_limits[StreamType::UniDi].is_new_stream(target);
                assert_eq!(
                    streams.input_frame(&frame(invalid), &mut stats),
                    Err(Error::StreamLimit)
                );
                assert_eq!(
                    streams.remote_stream_limits[StreamType::UniDi].is_new_stream(target),
                    new
                );
                assert_eq!(streams.implicit_uni, gaps);
                assert!(streams.recv.get_mut(invalid).is_err());
                assert!(!streams.events.has_events());
                streams.input_frame(&frame(target), &mut stats).unwrap();
                assert_eq!(
                    streams.events.next_event(),
                    Some(ConnectionEvent::NewStream { stream_id: target })
                );
                streams.input_frame(&frame(target), &mut stats).unwrap();
                assert!(
                    !streams
                        .events
                        .events()
                        .any(|e| matches!(e, ConnectionEvent::NewStream { .. }))
                );
            }
        }
    }

    #[test]
    fn local_operations_do_not_announce_remote_uni() {
        let mut streams = with_uni_limit(Role::Client, 4);
        let mut stats = FrameStats::default();
        let low = StreamId::new(3);
        let high = StreamId::new(15);
        streams.input_frame(&blocked(high), &mut stats).unwrap();
        assert!(
            streams
                .events
                .events()
                .eq([ConnectionEvent::NewStream { stream_id: high }])
        );
        assert_eq!(streams.recv(low, &mut [0]).unwrap(), (0, false));
        let zeros = streams.recv_stats(low).unwrap();
        assert_eq!((zeros.bytes_read, zeros.bytes_received), (0, 0));
        streams.keep_alive(low, false).unwrap();
        assert!(streams.recv.get_mut(low).is_err());
        for invalid in [StreamId::new(2), StreamId::new(19)] {
            assert_eq!(streams.recv(invalid, &mut []), Err(Error::InvalidStreamId));
            assert!(matches!(
                streams.recv_stats(invalid),
                Err(Error::InvalidStreamId)
            ));
            assert_eq!(
                streams.keep_alive(invalid, false),
                Err(Error::InvalidStreamId)
            );
        }
        streams.stop_sending(low, 7).unwrap();
        let token = StreamRecoveryToken::StopSending { stream_id: low };
        streams.lost(&token);
        streams.acked(&token);
        streams.cleanup_closed_streams();
        assert_eq!(streams.implicit_uni, BTreeMap::from([(0, 3)]));
        assert!(streams.recv.get_mut(low).is_ok());
        assert!(!streams.events.has_events());
        streams.input_frame(&reset(low), &mut stats).unwrap();
        assert!(streams.events.events().eq([
            ConnectionEvent::NewStream { stream_id: low },
            ConnectionEvent::RecvStreamReset {
                stream_id: low,
                app_error: 3
            }
        ]));
        streams.cleanup_closed_streams();
        assert_eq!(streams.remote_stream_limits[StreamType::UniDi].retired(), 1);
        assert!(streams.recv.get_mut(low).is_err());
        assert_eq!(streams.recv(low, &mut []), Err(Error::InvalidStreamId));
    }

    #[test]
    fn peer_fin_after_local_stop_can_be_the_last_notification() {
        let mut streams = with_uni_limit(Role::Client, 3);
        let mut stats = FrameStats::default();
        let high = StreamId::new(11);
        let low = StreamId::new(7);
        streams.input_frame(&blocked(high), &mut stats).unwrap();
        assert!(
            streams
                .events
                .events()
                .eq([ConnectionEvent::NewStream { stream_id: high }])
        );

        streams.stop_sending(low, 7).unwrap();
        assert!(!streams.events.has_events());
        streams.input_frame(&fin(low), &mut stats).unwrap();
        streams.acked(&StreamRecoveryToken::StopSending { stream_id: low });
        streams.cleanup_closed_streams();
        assert!(
            streams
                .events
                .events()
                .eq([ConnectionEvent::NewStream { stream_id: low }])
        );
        assert!(matches!(
            streams.recv_stats(low),
            Err(Error::InvalidStreamId)
        ));
    }

    #[test]
    fn clearing_remote_uni_drops_gaps_and_local_state() {
        for clear in [Streams::clear_streams, Streams::zero_rtt_rejected] {
            let mut streams = with_uni_limit(Role::Client, 4);
            let high = StreamId::new(15);
            let low = StreamId::new(3);
            streams
                .input_frame(&blocked(high), &mut FrameStats::default())
                .unwrap();
            streams.keep_alive(low, true).unwrap();
            assert!(streams.need_keep_alive());
            assert_eq!(streams.implicit_uni, BTreeMap::from([(0, 3)]));
            clear(&mut streams);
            assert!(streams.implicit_uni.is_empty());
            assert!(!streams.need_keep_alive());
            for id in [low, high] {
                assert!(matches!(
                    streams.recv_stats(id),
                    Err(Error::InvalidStreamId)
                ));
            }
        }
    }
}
