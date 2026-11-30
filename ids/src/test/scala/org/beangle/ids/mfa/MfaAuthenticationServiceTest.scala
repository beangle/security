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

import org.beangle.commons.codec.binary.Base32
import org.beangle.ids.service.LoginRetryService
import org.beangle.ids.service.UserMobileProvider
import org.beangle.ids.service.UserMobileProvider.MobileInfo
import org.beangle.notify.sms.{Mobile, SmsResponse, SmsSender, User}
import org.beangle.security.mfa.{MfaSecretCipher, TotpSecretGenerator, TotpService}
import org.beangle.security.session.Session
import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

class MfaAuthenticationServiceTest extends AnyFunSuite, Matchers {

  private val agent = new Session.Agent("test", "127.0.0.1", "test")
  private val secret = "12345678901234567890".getBytes("US-ASCII")

  private class FakePolicy(var setEnabled: Boolean, var setMethods: Set[MfaMethod]) extends MfaPolicyProvider {
    override def enabled: Boolean = setEnabled
    override def methods: Set[MfaMethod] = setMethods
    override def issuer: String = "Test Issuer"
  }

  private class FakeCredentials extends MfaCredentialStore {
    var bound = false
    var binds = 0
    override def hasTotp(username: String): Boolean = bound
    override def secretOf(username: String): Option[Array[Byte]] = if bound then Some(secret) else None
    override def bindTotp(username: String, raw: Array[Byte]): Boolean = {
      bound = true
      binds += 1
      true
    }
  }

  private class FakeMobile extends UserMobileProvider {
    var mobile: Option[String] = Some("13812345678")
    override def get(principal: String): Option[MobileInfo] = mobile.map(m => MobileInfo(principal, "Alice", m))
  }

  private class RecordingSender extends SmsSender {
    val messages = scala.collection.mutable.Buffer.empty[String]
    override def send(receiver: Mobile, contents: String): SmsResponse = {
      messages += contents
      SmsResponse.ok("ok")
    }
    override def send(receiver: User, contents: String): SmsResponse = SmsResponse.ok("ok")
  }

  private class FakeRetry extends LoginRetryService {
    var fails = 0
    override def getFailCount(principal: String): Int = fails
    override def incFailCount(principal: String, agent: Session.Agent): Int = {
      fails += 1
      fails
    }
    override def isOverMaxTries(principal: String): Boolean = false
    override def maxAuthTries: Int = 5
  }

  private class FakeQr extends MfaQrCodeRenderer {
    override def otpauthUrl(issuer: String, account: String, secret: Array[Byte]): String = {
      s"otpauth://totp/$issuer:$account"
    }

    override def dataUri(content: String): String = "data:image/png;base64,stub"
  }

  private class Fixture(methods: Set[MfaMethod], bound: Boolean = false) {
    val policy = new FakePolicy(true, methods)
    val credentials = new FakeCredentials
    credentials.bound = bound
    val challengeService = new MfaChallengeService
    challengeService.cache = MfaCaches.build("test_mfa_auth", classOf[MfaChallenge], 300, None)
    val cipher = new MfaSecretCipher("unit-test-mfa-key")
    val totpService = new TotpService
    totpService.replayCache = TotpService.inMemory()
    val mobile = new FakeMobile
    val sender = new RecordingSender
    val smsService = new MfaSmsChallengeService("unit-test-mfa-key")
    smsService.challengeService = challengeService
    smsService.mobileProvider = mobile
    smsService.smsSender = Some(sender)
    val retry = new FakeRetry

    val auth = new MfaAuthenticationService
    auth.policyProvider = policy
    auth.challengeService = challengeService
    auth.credentialStore = credentials
    auth.totpService = totpService
    auth.secretGenerator = new TotpSecretGenerator
    auth.smsService = smsService
    auth.qrRenderer = new FakeQr
    auth.loginRetryService = retry
    auth.cipher = cipher
  }

  test("only totp policy exposes totp") {
    val f = new Fixture(Set(MfaMethod.Totp), bound = true)
    val vm = f.auth.suspend("alice", Some("/app"), None).toOption.get
    vm.methods.map(_.method) should be(Seq(MfaMethod.Totp))
    vm.methods.head.bound should be(true)
    vm.methods.head.hasQr should be(false)
  }

  test("totp and sms are both exposed when mobile and channel exist") {
    val f = new Fixture(Set(MfaMethod.Totp, MfaMethod.Sms), bound = true)
    val vm = f.auth.suspend("alice", None, None).toOption.get
    vm.methods.map(_.method) should be(Seq(MfaMethod.Totp, MfaMethod.Sms))
    vm.methods.last.maskedMobile should be(Some("138****5678"))
    vm.smsChannelAvailable should be(true)
  }

  test("sms is hidden without mobile or sender") {
    val f = new Fixture(Set(MfaMethod.Totp, MfaMethod.Sms), bound = true)
    f.mobile.mobile = None
    f.auth.suspend("alice", None, None).toOption.get.methods.map(_.method) should be(Seq(MfaMethod.Totp))
    f.mobile.mobile = Some("13812345678")
    f.smsService.smsSender = None
    f.auth.suspend("alice", None, None).toOption.get.methods.map(_.method) should be(Seq(MfaMethod.Totp))
  }

  test("no available method fails closed") {
    val f = new Fixture(Set(MfaMethod.Sms), bound = false)
    f.mobile.mobile = None
    f.auth.suspend("alice", None, None) should be(Left(MfaChallengeError.NoMethod))
  }

  test("unbound totp exposes qr and binds only after a correct code") {
    val f = new Fixture(Set(MfaMethod.Totp), bound = false)
    val vm = f.auth.suspend("alice", None, None).toOption.get
    vm.methods.head.bound should be(false)
    vm.methods.head.hasQr should be(true)

    val challenge = f.challengeService.load(vm.challengeId).toOption.get
    challenge.pendingSecret should be(defined)
    challenge.pendingSecret.get.startsWith("v1:") should be(true)

    val now = System.currentTimeMillis()
    f.totpService.clock = () => now
    val pending = Base32.decode(f.cipher.decrypt(challenge.pendingSecret.get))
    val code = f.totpService.codeAt(pending, now)
    f.auth.verify(vm.challengeId, "totp", code, agent) match {
      case MfaVerifyResult.Success(username, _, _) => username should be("alice")
      case other => fail("unexpected: " + other)
    }
    f.credentials.binds should be(1)
  }

  test("wrong totp code retries and locks after three attempts") {
    val f = new Fixture(Set(MfaMethod.Totp), bound = true)
    val vm = f.auth.suspend("alice", None, None).toOption.get
    f.auth.verify(vm.challengeId, "totp", "000000", agent).isInstanceOf[MfaVerifyResult.Retry] should be(true)
    f.auth.verify(vm.challengeId, "totp", "111111", agent).isInstanceOf[MfaVerifyResult.Retry] should be(true)
    f.auth.verify(vm.challengeId, "totp", "222222", agent).isInstanceOf[MfaVerifyResult.Restart] should be(true)
    f.retry.fails should be(3)
  }

  test("challenge is consumed after success so replay cannot create a second login") {
    val f = new Fixture(Set(MfaMethod.Totp), bound = true)
    val vm = f.auth.suspend("alice", None, None).toOption.get
    val now = System.currentTimeMillis()
    f.totpService.clock = () => now
    val code = f.totpService.codeAt(secret, now)
    f.auth.verify(vm.challengeId, "totp", code, agent).isInstanceOf[MfaVerifyResult.Success] should be(true)
    f.auth.verify(vm.challengeId, "totp", code, agent).isInstanceOf[MfaVerifyResult.Restart] should be(true)
  }

  test("sms result success carries the server side service") {
    val f = new Fixture(Set(MfaMethod.Sms), bound = false)
    val vm = f.auth.suspend("alice", Some("/app"), None).toOption.get
    f.auth.sendSms(vm.challengeId).isRight should be(true)
    val challenge = f.challengeService.load(vm.challengeId).toOption.get
    val code = "[0-9]{6}".r.findFirstIn(f.sender.messages.last).get
    f.auth.verify(vm.challengeId, "sms", code, agent) match {
      case MfaVerifyResult.Success(username, service, _) =>
        username should be("alice")
        service should be(Some("/app"))
      case other => fail("unexpected: " + other)
    }
    f.challengeService.load(challenge.id) should be(Left(MfaChallengeError.NotFound))
  }

  test("isService is only rejected when policy is enabled") {
    val f = new Fixture(Set(MfaMethod.Totp), bound = true)
    f.auth.rejectNonPageLogin(true) should be(true)
    f.auth.rejectNonPageLogin(false) should be(false)
    f.policy.setEnabled = false
    f.auth.rejectNonPageLogin(true) should be(false)
  }
}
