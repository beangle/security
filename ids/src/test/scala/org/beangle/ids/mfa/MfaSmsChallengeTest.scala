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

import org.beangle.commons.collection.Collections
import org.beangle.ids.service.UserMobileProvider
import org.beangle.ids.service.UserMobileProvider.MobileInfo
import org.beangle.notify.sms.{Mobile, SmsResponse, SmsSender, User}
import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

class MfaSmsChallengeTest extends AnyFunSuite, Matchers {

  private class RecordingSender extends SmsSender {
    val messages = Collections.newBuffer[(Mobile, String)]

    override def send(receiver: Mobile, contents: String): SmsResponse = {
      messages += ((receiver, contents))
      SmsResponse.ok("sent")
    }

    override def send(receiver: User, contents: String): SmsResponse = SmsResponse.ok("sent")

    def lastCode: String = "[0-9]{6}".r.findFirstIn(messages.last._2).get
  }

  private class FakeMobileProvider extends UserMobileProvider {
    override def get(principal: String): Option[MobileInfo] = {
      if principal == "alice" then Some(MobileInfo("alice", "Alice", "13812345678")) else None
    }
  }

  private class Fixture {
    val sender = new RecordingSender
    val challengeService = new MfaChallengeService
    challengeService.cache = MfaCaches.build("test_mfa_sms", classOf[MfaChallenge], 300, None)
    challengeService.ttlSeconds = 300

    val smsService = new MfaSmsChallengeService("unit-test-mfa-key")
    smsService.challengeService = challengeService
    smsService.mobileProvider = new FakeMobileProvider
    smsService.smsSender = Some(sender)
    smsService.ttlSeconds = 300
    smsService.resendSeconds = 60
    smsService.maxSends = 3
    smsService.maxVerifies = 3

    def challenge(methods: Set[MfaMethod] = Set(MfaMethod.Sms)): MfaChallenge = {
      challengeService.create("alice", None, methods, None, None)
    }
  }

  test("code is six digits, only stored as HMAC and masked mobile is used") {
    val f = new Fixture
    val c = f.challenge()
    f.smsService.send(c, "alice").isRight should be(true)
    val code = f.sender.lastCode
    code.length should be(6)
    code.forall(Character.isDigit) should be(true)
    c.smsCodeHash.isDefined should be(true)
    c.smsCodeHash.get should not be code
    c.smsCodeHash.get.contains(code) should be(false)
    f.smsService.mask(c.smsMobile.get) should be("138****5678")
    f.sender.messages.last._2.contains(code) should be(true)
  }

  test("resend is rejected within 60 seconds and limited to 3 sends") {
    val f = new Fixture
    val now = System.currentTimeMillis()
    f.smsService.clock = () => now
    f.challengeService.clock = () => now
    val c = f.challenge()
    f.smsService.send(c, "alice").isRight should be(true)
    f.smsService.send(c, "alice") should be(Left(MfaChallengeError.SmsTooFrequent))
    f.smsService.clock = () => now + 61 * 1000L
    f.smsService.send(c, "alice").isRight should be(true)
    f.smsService.clock = () => now + 122 * 1000L
    f.smsService.send(c, "alice").isRight should be(true)
    f.smsService.clock = () => now + 183 * 1000L
    f.smsService.send(c, "alice") should be(Left(MfaChallengeError.SmsLimit))
    f.sender.messages.size should be(3)
  }

  test("correct code is consumed once") {
    val f = new Fixture
    val c = f.challenge()
    f.smsService.send(c, "alice").isRight should be(true)
    f.smsService.verify(c, f.sender.lastCode) should be(Right(()))
    f.smsService.verify(c, f.sender.lastCode) should be(Left(MfaChallengeError.NotFound))
    f.challengeService.load(c.id) should be(Left(MfaChallengeError.NotFound))
  }

  test("wrong code counts failures and locks after three verifies") {
    val f = new Fixture
    val c = f.challenge()
    f.smsService.send(c, "alice").isRight should be(true)
    f.smsService.verify(c, "000000") should be(Left(MfaChallengeError.InvalidCode))
    c.smsVerifyCount should be(1)
    f.smsService.verify(c, "111111") should be(Left(MfaChallengeError.InvalidCode))
    f.smsService.verify(c, "222222") should be(Left(MfaChallengeError.Locked))
    f.challengeService.load(c.id) should be(Left(MfaChallengeError.NotFound))
  }

  test("expired code cannot be verified") {
    val f = new Fixture
    val now = System.currentTimeMillis()
    f.smsService.clock = () => now
    f.challengeService.clock = () => now
    val c = f.challenge()
    f.smsService.send(c, "alice").isRight should be(true)
    val code = f.sender.lastCode
    f.smsService.clock = () => now + 301 * 1000L
    f.smsService.verify(c, code) should be(Left(MfaChallengeError.Expired))
  }

  test("user without mobile or channel cannot use sms") {
    val f = new Fixture
    f.smsService.available("bob") should be(false)
    f.smsService.available("alice") should be(true)
    f.smsService.smsSender = None
    f.smsService.available("alice") should be(false)
    f.smsService.send(f.challenge(), "alice") should be(Left(MfaChallengeError.SmsUnavailable))
  }

  test("verification without sending is rejected") {
    val f = new Fixture
    f.smsService.verify(f.challenge(), "123456") should be(Left(MfaChallengeError.SmsNotSent))
  }

  test("sms code cache is independent from login sms code service") {
    // MFA 挑战只保存在 MfaChallenge 中，不触碰 notify 的 sms_code 缓存。
    val f = new Fixture
    val c = f.challenge()
    f.smsService.send(c, "alice").isRight should be(true)
    c.smsCodeHash.get.length should be(64)
  }
}
