/*
 * Copyright (C) 2005, The Beangle Software.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package org.beangle.ids.mfa

import org.beangle.commons.io.DefaultBinarySerializer
import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

class MfaChallengeSerializationTest extends AnyFunSuite, Matchers {

  private def roundTrip(challenge: MfaChallenge): MfaChallenge = {
    val serializer = new DefaultBinarySerializer
    serializer.registerClass(classOf[MfaChallenge])
    serializer.asObject(classOf[MfaChallenge], serializer.asBytes(challenge))
  }

  test("externalizable roundtrip preserves challenge fields") {
    val challenge = new MfaChallenge
    challenge.id = "challenge-1"
    challenge.username = "alice"
    challenge.service = Some("https://app.example/cas")
    challenge.methods = Set(MfaMethod.Totp, MfaMethod.Sms)
    challenge.pendingSecret = Some("encrypted-secret")
    challenge.phase = MfaChallengePhase.Verifying
    challenge.smsMobile = Some("138****5678")
    challenge.smsCodeHash = Some("hmac-digest")
    challenge.smsSentAt = 123456789L
    challenge.smsSendCount = 2
    challenge.smsVerifyCount = 1
    challenge.failures = 3
    challenge.createdAt = 987654321L
    challenge.editMessage = Some("password expired")

    val restored = roundTrip(challenge)
    restored.id should be(challenge.id)
    restored.username should be(challenge.username)
    restored.service should be(challenge.service)
    restored.methods should be(challenge.methods)
    restored.pendingSecret should be(challenge.pendingSecret)
    restored.phase should be(challenge.phase)
    restored.smsMobile should be(challenge.smsMobile)
    restored.smsCodeHash should be(challenge.smsCodeHash)
    restored.smsSentAt should be(challenge.smsSentAt)
    restored.smsSendCount should be(challenge.smsSendCount)
    restored.smsVerifyCount should be(challenge.smsVerifyCount)
    restored.failures should be(challenge.failures)
    restored.createdAt should be(challenge.createdAt)
    restored.editMessage should be(challenge.editMessage)
  }

  test("externalizable roundtrip preserves empty options and methods") {
    val challenge = new MfaChallenge
    challenge.id = "challenge-2"
    challenge.username = "bob"
    challenge.phase = MfaChallengePhase.Selecting

    val restored = roundTrip(challenge)
    restored.id should be("challenge-2")
    restored.username should be("bob")
    restored.service should be(None)
    restored.methods should be(Set.empty)
    restored.pendingSecret should be(None)
    restored.phase should be(MfaChallengePhase.Selecting)
    restored.smsMobile should be(None)
    restored.smsCodeHash should be(None)
    restored.editMessage should be(None)
  }
}
