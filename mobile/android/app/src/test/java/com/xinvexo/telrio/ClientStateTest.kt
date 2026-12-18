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
