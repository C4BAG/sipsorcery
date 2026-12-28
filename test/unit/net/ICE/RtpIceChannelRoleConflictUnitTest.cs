//-----------------------------------------------------------------------------
// Filename: RtpIceChannelRoleConflictUnitTest.cs
//
// Description: Tests for ICE role conflicts in RtpIceChannel (RFC 8445 Sections
// 7.2.5.1 and 7.3.1.1): both agents claiming the same role. A 487 Role Conflict
// answer to a check switches the channel's role and the pair is checked again
// rather than failed, and a binding request claiming the channel's role is
// resolved by the tiebreakers. Modelled on the upstream tests of the same name
// (sipsorcery-org/sipsorcery #2023, #2110), written for this fork's code base.
//
// History:
// 28 Dec 2026  C4B             Created.
//
// License:
// BSD 3-Clause "New" or "Revised" License, see included LICENSE.md file.
//-----------------------------------------------------------------------------

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using SIPSorcery.Sys;
using Xunit;

namespace SIPSorcery.Net.UnitTests
{
    [Trait("Category", "unit")]
    public class RtpIceChannelRoleConflictUnitTest
    {
        private const string PEER_USER = "peer";
        private const string PEER_PASSWORD = "peerpasswordpeerpassword";

        private readonly Microsoft.Extensions.Logging.ILogger logger;

        public RtpIceChannelRoleConflictUnitTest(Xunit.Abstractions.ITestOutputHelper output)
        {
            logger = SIPSorcery.UnitTests.TestLogHelper.InitTestLogger(output);
        }

        /// <summary>
        /// The 487 is sent and parsed with its code: the error code attribute used to be written without a
        /// value, so the message length left it out and the class landed in the length field.
        /// </summary>
        [Fact]
        public void ErrorCodeAttributeRoundTrips()
        {
            var message = new STUNMessage(STUNMessageTypesEnum.BindingErrorResponse);
            message.Attributes.Add(new STUNErrorCodeAttribute(487, "Role Conflict"));
            byte[] buffer = message.ToByteBufferStringKey(PEER_PASSWORD, true);

            var parsed = STUNMessage.ParseSTUNMessage(buffer, buffer.Length);
            var error = parsed.Attributes.OfType<STUNErrorCodeAttribute>().Single();

            Assert.Equal(487, error.ErrorCode);
            Assert.Equal("Role Conflict", error.ReasonPhrase);
            Assert.True(parsed.CheckIntegrity(Encoding.UTF8.GetBytes(PEER_PASSWORD)), "The message integrity doesn't cover the error code.");
            Assert.True(ChecklistEntry.IsRoleConflictResponse(parsed));
        }

        /// <summary>
        /// A binding request claiming the channel's own role (RFC 8445 Section 7.3.1.1). With the larger
        /// tiebreaker the channel keeps its role and answers 487, authenticated with its password, and the
        /// request goes no further. With the smaller one it takes the other role and answers the request.
        /// </summary>
        [Theory]
        [InlineData(true, false)]
        [InlineData(true, true)]
        [InlineData(false, false)]
        [InlineData(false, true)]
        public async Task ConflictingRequestIsResolvedByTiebreaker(bool controlling, bool remoteTiebreakerLarger)
        {
            logger.LogDebug($"--> {nameof(ConflictingRequestIsResolvedByTiebreaker)} controlling {controlling} remote tiebreaker larger {remoteTiebreakerLarger}");

            var channel = NewChannel(controlling);
            using (var peer = new FakeIcePeer(channel))
            {
                try
                {
                    ulong remoteTiebreaker = remoteTiebreakerLarger ? ulong.MaxValue : 0;
                    Assert.True(channel.IceTiebreaker != ulong.MaxValue, "The channel's random tiebreaker is the largest possible.");

                    var answer = await peer.SendRequest(claimControlling: controlling, tiebreaker: remoteTiebreaker);

                    if (remoteTiebreakerLarger == controlling)
                    {
                        // The channel controlling and the remote's larger, or the channel controlled and its own larger.
                        Assert.Equal(STUNMessageTypesEnum.BindingSuccessResponse, answer.Header.MessageType);
                        Assert.Equal(!controlling, channel.IsController);
                        Assert.NotNull(EntryFor(channel, peer));
                    }
                    else
                    {
                        Assert.Equal(STUNMessageTypesEnum.BindingErrorResponse, answer.Header.MessageType);
                        Assert.Equal(487, FakeIcePeer.ErrorCode(answer));
                        Assert.True(answer.CheckIntegrity(Encoding.UTF8.GetBytes(channel.LocalIcePassword)), "The 487 isn't authenticated.");
                        Assert.Equal(controlling, channel.IsController);
                        Assert.Null(EntryFor(channel, peer));
                    }
                }
                finally
                {
                    channel.Close("normal");
                }
            }
        }

        /// <summary>
        /// The remote peer keeps the role the channel starts with and answers each check claiming it with a
        /// 487 (RFC 8445 Section 7.3.1.1). The channel takes the other role, changes its tiebreaker and checks
        /// the pair again claiming the new role (Section 7.2.5.1). The pair isn't failed, and the channel
        /// connects in its new role: nominating the pair itself once controlling, taking the peer's
        /// nomination once controlled.
        /// </summary>
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public async Task RoleConflictResponseSwitchesRoleAndChecksAgain(bool controlling)
        {
            logger.LogDebug($"--> {nameof(RoleConflictResponseSwitchesRoleAndChecksAgain)} controlling {controlling}");

            var channel = NewChannel(controlling);
            using (var peer = new FakeIcePeer(channel))
            {
                peer.Answer = check => FakeIcePeer.ClaimedRole(check) == controlling ? 487 : 0;
                try
                {
                    channel.AddRemoteCandidate(peer.Candidate());

                    await WaitFor(() => channel.IsController == !controlling, "the role switched");
                    await WaitFor(() => peer.Checks.Any(x => FakeIcePeer.ClaimedRole(x) == !controlling), "the pair checked again in the new role");

                    var sent = peer.Checks.ToArray();
                    ulong firstTiebreaker = FakeIcePeer.Tiebreaker(sent[0]);
                    Assert.Equal(controlling, FakeIcePeer.ClaimedRole(sent[0]));
                    Assert.NotEqual(firstTiebreaker, channel.IceTiebreaker);
                    AssertEachRoleClaimedWithItsTiebreaker(sent, controlling, firstTiebreaker);

                    if (controlling)
                    {
                        // Controlled now, the channel waits for the peer to nominate.
                        await WaitFor(() => EntryFor(channel, peer)?.State == ChecklistEntryState.Succeeded, "the pair checked");
                        Assert.Equal(0, peer.NominationsReceived);
                        Assert.NotEqual(RTCIceConnectionState.connected, channel.IceConnectionState);

                        var answer = await peer.SendRequest(claimControlling: true, tiebreaker: 1, useCandidate: true);
                        Assert.Equal(STUNMessageTypesEnum.BindingSuccessResponse, answer.Header.MessageType);
                    }
                    else
                    {
                        // Controlling now, the channel nominates the pair itself.
                        await WaitFor(() => peer.NominationsReceived > 0, "a nomination from the channel");
                    }

                    await WaitFor(() => IsConnectedTo(channel, peer), "connected");
                    Assert.DoesNotContain(channel._checklist.ToArray(), x => x.State == ChecklistEntryState.Failed);
                    AssertEachRoleClaimedWithItsTiebreaker(peer.Checks.ToArray(), controlling, firstTiebreaker);
                }
                finally
                {
                    channel.Close("normal");
                }
            }
        }

        /// <summary>
        /// The FreeSWITCH case (ice_controlled=true on the answering leg, FreeSWITCH 1.11): the channel answered
        /// an offer and is controlled, and so is the peer, with tiebreaker 0. The peer answers the channel's
        /// checks with 487 and sends its own checks claiming the controlled role. The channel takes the
        /// controlling role, nominates and connects. Before the role conflict was repaired it stayed controlled,
        /// nobody nominated, and the call had no media path.
        /// </summary>
        [Fact]
        public async Task BothControlled_ChannelTakesControlAndNominates()
        {
            logger.LogDebug($"--> {nameof(BothControlled_ChannelTakesControlAndNominates)}");

            var channel = NewChannel(controlling: false);
            using (var peer = new FakeIcePeer(channel))
            {
                peer.Answer = check => FakeIcePeer.ClaimedRole(check) == false ? 487 : 0;
                try
                {
                    channel.AddRemoteCandidate(peer.Candidate());

                    var answer = await peer.SendRequest(claimControlling: false, tiebreaker: 0);
                    Assert.Equal(STUNMessageTypesEnum.BindingSuccessResponse, answer.Header.MessageType);
                    Assert.True(channel.IsController, "the channel didn't take the controlling role");

                    await WaitFor(() => peer.NominationsReceived > 0, "a nomination from the channel");
                    await WaitFor(() => IsConnectedTo(channel, peer), "connected");
                }
                finally
                {
                    channel.Close("normal");
                }
            }
        }

        /// <summary>
        /// Two channels of this library, both controlled or both controlling, connect: the tiebreakers pick
        /// one controlling agent and it nominates. Without the repair both controlled never connect.
        /// </summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task TwoChannelsInTheSameRoleConnect(bool controlling)
        {
            logger.LogDebug($"--> {nameof(TwoChannelsInTheSameRoleConnect)} controlling {controlling}");

            var channelA = new RtpIceChannel(IPAddress.Loopback, RTCIceComponent.rtp);
            var channelB = new RtpIceChannel(IPAddress.Loopback, RTCIceComponent.rtp);
            channelA.IsController = controlling;
            channelB.IsController = controlling;
            try
            {
                channelA.StartGathering();
                channelB.StartGathering();
                channelA.SetRemoteCredentials(channelB.LocalIceUser, channelB.LocalIcePassword);
                channelB.SetRemoteCredentials(channelA.LocalIceUser, channelA.LocalIcePassword);
                channelA.Candidates.ForEach(x => channelB.AddRemoteCandidate(x));
                channelB.Candidates.ForEach(x => channelA.AddRemoteCandidate(x));

                await WaitFor(() => channelA.IceConnectionState == RTCIceConnectionState.connected &&
                                    channelB.IceConnectionState == RTCIceConnectionState.connected, "both connected", 10);

                // Which one ends up controlling isn't predictable from the final tiebreakers: an agent that
                // gets a 487 changes its tiebreaker (RFC 8445 Section 7.2.5.1).
                Assert.NotEqual(channelA.IsController, channelB.IsController);
            }
            finally
            {
                channelA.Close("normal");
                channelB.Close("normal");
            }
        }

        /// <summary>
        /// A switch of role works out the pair priorities again (RFC 8445 Section 6.1.2.3), as they depend
        /// on which agent is controlling.
        /// </summary>
        [Fact]
        public async Task RoleSwitchRecomputesPairPriorities()
        {
            logger.LogDebug($"--> {nameof(RoleSwitchRecomputesPairPriorities)}");

            var channel = NewChannel(controlling: true);
            using (var peer = new FakeIcePeer(channel))
            {
                peer.Answer = check => FakeIcePeer.ClaimedRole(check) == true ? 487 : 0;
                try
                {
                    channel.AddRemoteCandidate(peer.Candidate());

                    await WaitFor(() => !channel.IsController, "the role switched");

                    var entry = EntryFor(channel, peer);
                    Assert.False(entry.IsLocalController);
                    Assert.Equal(new ChecklistEntry(entry.LocalCandidate, entry.RemoteCandidate, false).Priority, entry.Priority);
                }
                finally
                {
                    channel.Close("normal");
                }
            }
        }

        private static RtpIceChannel NewChannel(bool controlling)
        {
            var channel = new RtpIceChannel(IPAddress.Loopback, RTCIceComponent.rtp);
            channel.IsController = controlling;
            channel.SetRemoteCredentials(PEER_USER, PEER_PASSWORD);
            channel.StartGathering();
            return channel;
        }

        /// <summary>The channel's checklist entry for the peer's socket, from a copy of the checklist.</summary>
        private static ChecklistEntry EntryFor(RtpIceChannel channel, FakeIcePeer peer)
        {
            lock (channel._checklist)
            {
                return channel._checklist.FirstOrDefault(x => x.RemoteCandidate.DestinationEndPoint?.Port == peer.Port);
            }
        }

        private static bool IsConnectedTo(RtpIceChannel channel, FakeIcePeer peer) =>
            channel.IceConnectionState == RTCIceConnectionState.connected &&
            channel.NominatedEntry?.RemoteCandidate.DestinationEndPoint?.Port == peer.Port;

        /// <summary>
        /// Each check claims the role it was sent in with that role's tiebreaker: the first role with the
        /// first tiebreaker, the role a 487 left the channel in with a tiebreaker changed for it (RFC 8445
        /// Section 7.2.5.1). A check that mixes them went out partway through the switch.
        /// </summary>
        private static void AssertEachRoleClaimedWithItsTiebreaker(STUNMessage[] checks, bool firstRole, ulong firstTiebreaker)
        {
            foreach (var check in checks)
            {
                bool beforeTheSwitch = FakeIcePeer.Tiebreaker(check) == firstTiebreaker;
                Assert.Equal(beforeTheSwitch ? firstRole : !firstRole, FakeIcePeer.ClaimedRole(check));
            }
        }

        private static async Task WaitFor(Func<bool> condition, string what, int seconds = 5)
        {
            var until = DateTime.Now.AddSeconds(seconds);
            while (!condition())
            {
                if (DateTime.Now > until)
                {
                    throw new TimeoutException($"Not {what} within {seconds} s.");
                }
                await Task.Delay(20);
            }
        }

        /// <summary>
        /// The remote ICE agent, on a loopback UDP socket: answers the channel's checks (success, or an error
        /// code chosen per check by <see cref="Answer"/>) and sends checks of its own, claiming a role.
        /// </summary>
        private sealed class FakeIcePeer : IDisposable
        {
            private readonly RtpIceChannel _channel;
            private readonly UdpClient _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            private readonly ConcurrentDictionary<string, TaskCompletionSource<STUNMessage>> _pending =
                new ConcurrentDictionary<string, TaskCompletionSource<STUNMessage>>();
            private readonly ConcurrentQueue<STUNMessage> _checks = new ConcurrentQueue<STUNMessage>();
            private int _nominations;
            private volatile bool _closed;

            /// <summary>The error code to answer a check with, 0 for a success response.</summary>
            public Func<STUNMessage, int> Answer { get; set; } = _ => 0;

            public int Port => ((IPEndPoint)_udp.Client.LocalEndPoint).Port;

            /// <summary>The channel's checks, in the order received.</summary>
            public IEnumerable<STUNMessage> Checks => _checks;

            /// <summary>Checks with USE-CANDIDATE, answered with a success response.</summary>
            public int NominationsReceived => Volatile.Read(ref _nominations);

            public FakeIcePeer(RtpIceChannel channel)
            {
                _channel = channel;
                Task.Run(ReceiveLoop);
            }

            public RTCIceCandidate Candidate() =>
                RTCIceCandidate.Parse($"candidate:1 1 udp 2130706431 127.0.0.1 {Port} typ host generation 0");

            public static bool? ClaimedRole(STUNMessage check)
            {
                if (check.Attributes.Any(x => x.AttributeType == STUNAttributeTypesEnum.IceControlling))
                {
                    return true;
                }
                if (check.Attributes.Any(x => x.AttributeType == STUNAttributeTypesEnum.IceControlled))
                {
                    return false;
                }
                return null;
            }

            public static ulong Tiebreaker(STUNMessage check)
            {
                var role = check.Attributes.First(x => x.AttributeType == STUNAttributeTypesEnum.IceControlling ||
                                                       x.AttributeType == STUNAttributeTypesEnum.IceControlled);
                return NetConvert.ParseUInt64(role.Value, 0);
            }

            public static int ErrorCode(STUNMessage response) =>
                response.Attributes.OfType<STUNErrorCodeAttribute>().Select(x => x.ErrorCode).FirstOrDefault();

            /// <summary>Sends a check to the channel claiming a role and waits for the answer.</summary>
            public async Task<STUNMessage> SendRequest(bool claimControlling, ulong tiebreaker, bool useCandidate = false)
            {
                var request = new STUNMessage(STUNMessageTypesEnum.BindingRequest);
                request.AddUsernameAttribute($"{_channel.LocalIceUser}:{PEER_USER}");
                request.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.Priority, BitConverter.GetBytes(2130706431u)));
                request.Attributes.Add(new STUNAttribute(
                    claimControlling ? STUNAttributeTypesEnum.IceControlling : STUNAttributeTypesEnum.IceControlled,
                    NetConvert.GetBytes(tiebreaker)));
                if (useCandidate)
                {
                    request.Attributes.Add(new STUNAttribute(STUNAttributeTypesEnum.UseCandidate, null));
                }

                var answered = new TaskCompletionSource<STUNMessage>();
                _pending[Encoding.ASCII.GetString(request.Header.TransactionId)] = answered;

                byte[] buffer = request.ToByteBufferStringKey(_channel.LocalIcePassword, true);
                await _udp.SendAsync(buffer, buffer.Length, new IPEndPoint(IPAddress.Loopback, _channel.RTPPort));

                var done = await Task.WhenAny(answered.Task, Task.Delay(5000));
                if (done != answered.Task)
                {
                    throw new TimeoutException("The channel didn't answer the check.");
                }
                return answered.Task.Result;
            }

            private async Task ReceiveLoop()
            {
                while (!_closed)
                {
                    UdpReceiveResult received;
                    try
                    {
                        received = await _udp.ReceiveAsync();
                    }
                    catch (Exception)
                    {
                        return;
                    }

                    var message = STUNMessage.ParseSTUNMessage(received.Buffer, received.Buffer.Length);
                    if (message == null)
                    {
                        continue;
                    }

                    if (message.Header.MessageType == STUNMessageTypesEnum.BindingRequest)
                    {
                        _checks.Enqueue(message);
                        await AnswerCheck(message, received.RemoteEndPoint);
                    }
                    else
                    {
                        TaskCompletionSource<STUNMessage> answered;
                        if (_pending.TryRemove(Encoding.ASCII.GetString(message.Header.TransactionId), out answered))
                        {
                            answered.TrySetResult(message);
                        }
                    }
                }
            }

            private async Task AnswerCheck(STUNMessage check, IPEndPoint from)
            {
                int errorCode = Answer(check);
                STUNMessage response;
                if (errorCode == 0)
                {
                    response = new STUNMessage(STUNMessageTypesEnum.BindingSuccessResponse);
                    response.AddXORMappedAddressAttribute(from.Address, from.Port);
                    if (check.Attributes.Any(x => x.AttributeType == STUNAttributeTypesEnum.UseCandidate))
                    {
                        Interlocked.Increment(ref _nominations);
                    }
                }
                else
                {
                    response = new STUNMessage(STUNMessageTypesEnum.BindingErrorResponse);
                    response.Attributes.Add(new STUNErrorCodeAttribute(errorCode, errorCode == 487 ? "Role Conflict" : "Error"));
                }
                response.Header.TransactionId = check.Header.TransactionId;

                byte[] buffer = response.ToByteBufferStringKey(PEER_PASSWORD, true);
                await _udp.SendAsync(buffer, buffer.Length, from);
            }

            public void Dispose()
            {
                _closed = true;
                _udp.Close();
            }
        }
    }
}
