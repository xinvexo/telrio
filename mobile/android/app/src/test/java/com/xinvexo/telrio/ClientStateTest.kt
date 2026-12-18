package com.xinvexo.telrio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClientStateTest {
    @Test
    fun speakerphonePersistsDuringPendingDialAndResetsWhenLocalCallsEnd() {
        val pendingDial = Call(
            viewId = 1L,
            deviceId = "gw-1",
            callId = "pending-dial-1",
            lineLabel = "UK Line",
            lineNumber = "+447700900456",
            startedUnixSec = 100L,
            sampleRate = "16000",
            peerNumber = "10000",
            phase = "dialing",
            direction = "outbound",
            muted = false,
            claimedByOther = null,
            unclaimedActive = false,
            path = null,
        )
        val initial = ClientState(speaker = true).applyUpdate(
            Update(
                patch = Patch(liveCalls = Calls(activeCall = pendingDial, liveCalls = listOf(pendingDial))),
                connection = Connection("Demo sandbox", true, null),
                connected = true,
                cards = emptyMap(),
                feedback = emptyList(),
                audioMode = 0, // pending-dial-* still has audioMode == 0 until Hub acknowledges
            ),
        ) { Page() }
        assertTrue("speakerphone toggle must survive pending-dial audioMode=0", initial.speaker)

        val remoteOnly = pendingDial.copy(callId = "call-1", phase = "active", claimedByOther = "Mac")
        val afterHandoff = initial.applyUpdate(
            Update(
                patch = Patch(liveCalls = Calls(activeCall = remoteOnly, liveCalls = listOf(remoteOnly))),
                connection = null,
                connected = null,
                cards = emptyMap(),
                feedback = emptyList(),
                audioMode = 0,
            ),
        ) { Page() }
        assertFalse("speakerphone must reset when call moves to remote endpoint", afterHandoff.speaker)
    }

    @Test
    fun theCallPageIsOfACallOfThisClientsOwnAndNotOfOneAnotherClientCarries() {
        val ringing = Call(
            viewId = 7L,
            deviceId = "gw-1",
            callId = "call-7",
            lineLabel = "UK Line",
            lineNumber = "+447700900456",
            startedUnixSec = 100L,
            sampleRate = "16000",
            peerNumber = "10000",
            phase = "ringing",
            direction = "inbound",
            muted = false,
            claimedByOther = null,
            unclaimedActive = false,
            path = null,
        )
        val here = Calls(activeCall = ringing, liveCalls = listOf(ringing))
        assertEquals(ringing, here.stage)
        assertEquals(setOf(7L), here.own)

        // Answered on the Mac: this client says so above its pages, and has no page of the call.
        val elsewhere = ringing.copy(phase = "active", claimedByOther = "Mac")
        val there = Calls(activeCall = elsewhere, liveCalls = listOf(elsewhere))
        assertEquals(null, there.stage)
        assertTrue(there.own.isEmpty())

        // Taken over, it is this client's own anew: what brings its page up.
        val back = elsewhere.copy(claimedByOther = null)
        val again = Calls(activeCall = back, liveCalls = listOf(back))
        assertEquals(setOf(7L), again.own - there.own)

        // So is a second call that rings beside the one in front.
        val waiting = ringing.copy(viewId = 8L, callId = "call-8")
        val two = Calls(activeCall = back, liveCalls = listOf(back, waiting))
        assertEquals(back, two.stage)
        assertEquals(setOf(8L), two.own - again.own)
    }

    @Test
    fun aCallThatBecomesThisClientsOwnOnScreenIsOnItsWayToItsPageUntilThePageHasBeenSeen() {
        val dialed = Call(
            viewId = 1L,
            deviceId = "gw-1",
            callId = "pending-dial-1",
            lineLabel = "UK Line",
            lineNumber = "+447700900456",
            startedUnixSec = 100L,
            sampleRate = "16000",
            peerNumber = "10000",
            phase = "dialing",
            direction = "outbound",
            muted = false,
            claimedByOther = null,
            unclaimedActive = false,
            path = null,
        )
        fun ClientState.with(vararg calls: Call) = applyUpdate(
            Update(
                patch = Patch(liveCalls = Calls(activeCall = calls.firstOrNull(), liveCalls = calls.toList())),
                connection = null,
                connected = null,
                cards = emptyMap(),
                feedback = emptyList(),
                audioMode = 0,
            ),
        ) { Page() }

        // Dialled from the pages: its page is on its way, and the pages say nothing of it yet.
        val onPages = ClientState(visible = true).with(dialed)
        assertTrue(onPages.raising)
        assertTrue(onPages.callsSeen.isEmpty())

        // The page is up, the pages still behind it for a moment, then not.
        val coming = onPages.copy(callShown = true).seeing()
        assertTrue(coming.raising)
        val covered = coming.copy(visible = false).seeing()
        assertFalse(covered.raising)
        assertEquals(setOf(1L), covered.callsSeen)

        // Put away: the pages are back and nothing is on its way, whatever changes about the call.
        val back = covered.copy(visible = true, callShown = false).with(dialed.copy(callId = "call-1", phase = "active"))
        assertFalse(back.raising)
        assertEquals(setOf(1L), back.callsSeen)

        // A second call rings beside it: that one has not had the page.
        val waiting = dialed.copy(viewId = 2L, callId = "call-2", direction = "inbound", phase = "ringing")
        assertTrue(back.with(dialed, waiting).raising)

        // A call that is gone is forgotten, and nothing is raised where nothing is on screen.
        assertTrue(back.with().callsSeen.isEmpty())
        assertFalse(ClientState().with(dialed).raising)

        // On a locked screen the call page is there alone: seen as it comes.
        val locked = ClientState().with(dialed).copy(callShown = true).seeing()
        assertFalse(locked.raising)
        assertEquals(setOf(1L), locked.callsSeen)
    }

    @Test
    fun aSentenceIsFilledByNameAndKeepsWhatItIsNotGiven() {
        assertEquals("3 selected", "{n} selected".fill("n" to 3))
        assertEquals("Cannot call: no line", "{what}: {why}".fill("what" to "Cannot call", "why" to "no line"))
        // Substituted values are not rescanned for nested placeholders.
        assertEquals("{b} x", "{a} {b}".fill("a" to "{b}", "b" to "x"))
        assertEquals("{missing} {", "{missing} {".fill("n" to 1))
    }

    @Test
    fun pendingSmsMatchesCardThreadsAcrossGatewayMoves() {
        val pending = PendingSms(
            reqId = 42L,
            deviceId = "gw-2",
            lineIccid = "",
            peerNumber = "+447700900111",
            lineLabel = "VOXI · 456",
            text = "hello",
            timestampSec = 1700000000L,
        )
        val threadKeyWithNumber = ThreadKey("+447700900456", "+447700900111")
        assertTrue(pending.matches(threadKeyWithNumber))
        assertFalse(pending.matches(ThreadKey("+447700900456", "+447700900999")))
    }

    @Test
    fun incrementalSmsAndHistoryPatchesMergeAcrossGatewaysForSameCard() {
        val key = ThreadKey("894401", "10000")
        val state1 = ClientState(thread = key).applyUpdate(
            Update(
                patch = Patch(
                    sms = SmsPatch(
                        reset = true,
                        upsertedThreads = listOf(
                            Conversation("894401", "UK", "10000", "OTP", 10L, 1L, 0),
                        ),
                        removedThreads = emptyList(),
                        upsertedMessages = emptyList(),
                        removedSeqs = emptyList(),
                        unreadTotal = 0,
                    ),
                ),
                connection = null,
                connected = true,
                cards = emptyMap(),
                feedback = emptyList(),
                audioMode = 0,
            ),
        ) {
            Page(
                messages = listOf(Message(1L, "gw-1", "894401", "", "UK", "10000", "OTP", "out", 10L)),
                hasOlder = false,
            )
        }
        assertEquals(1, state1.page.messages.size)

        // Message #2 arrives for the same card `894401` after it moved from `gw-1` to `gw-2`:
        val state2 = state1.applyUpdate(
            Update(
                patch = Patch(
                    sms = SmsPatch(
                        reset = false,
                        upsertedThreads = listOf(
                            Conversation("894401", "UK", "10000", "Code 123456", 12L, 2L, 1, "123456"),
                        ),
                        removedThreads = emptyList(),
                        upsertedMessages = listOf(
                            Message(2L, "gw-2", "894401", "", "UK", "10000", "Code 123456", "in", 12L, "123456"),
                        ),
                        removedSeqs = emptyList(),
                        unreadTotal = 1,
                    ),
                ),
                connection = null,
                connected = null,
                cards = emptyMap(),
                feedback = emptyList(),
                audioMode = 0,
            ),
        ) { Page() }
        assertEquals(listOf(1L, 2L), state2.page.messages.map(Message::seq))
        assertEquals(1, state2.unread)
        assertEquals("123456", state2.threads.single().latestOtp)

        val voxi = ReadyLine(
            deviceId = "zte",
            iccid = "894401",
            number = "+447700900082",
            slotSelector = "894401",
            threadLineKey = "894401",
            pill = "VOXI · 082",
            dialerPill = "VOXI · 082 · VoWiFi",
            menuTitle = "VOXI · +447700900082",
            menuSubtitle = "Vodafone UK · VoWiFi ready",
            isDefault = true,
        )
        val withLine = state2.copy(lines = listOf(voxi))
        assertEquals(voxi, withLine.senderFor(""))
        assertEquals(voxi, withLine.senderFor("894401"))
        assertEquals(null, withLine.senderFor("+8613800138002"))
    }
}
