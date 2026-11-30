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

import org.beangle.ids.service.UserMobileProvider
import org.beangle.ids.service.UserMobileProvider.MobileInfo
import org.beangle.notify.sms.{Mobile, SmsSender}
import org.beangle.security.mfa.MfaSecretCipher
import scala.compiletime.uninitialized

import java.nio.charset.StandardCharsets
import java.security.{MessageDigest, SecureRandom}
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** SMS second factor, isolated from the SMS-login code cache.
 *
 *  Only an HMAC-SHA256 digest derived from the configured HMAC key is stored; the code is
 *  consumed once and the mobile number is shown masked.
 */
class MfaSmsChallengeService(val hmacKey: String) {

  var challengeService: MfaChallengeService = uninitialized
  var mobileProvider: UserMobileProvider = uninitialized
  var smsSender: Option[SmsSender] = None
  var ttlSeconds: Int = 300
  var resendSeconds: Int = 60
  var maxSends: Int = 3
  var maxVerifies: Int = 3
  var clock: () => Long = () => System.currentTimeMillis()

  private val random = new SecureRandom()
  private val hmacSecret = new SecretKeySpec(MfaSecretCipher.derive(hmacKey), "HmacSHA256")

  def channelAvailable: Boolean = smsSender.nonEmpty

  def mobileOf(username: String): Option[MobileInfo] = {
    mobileProvider.get(username).filter(info => null != info.mobile && validMobile(info.mobile))
  }

  def available(username: String): Boolean = channelAvailable && mobileOf(username).nonEmpty

  def mask(mobile: String): String = {
    if null != mobile && mobile.length == 11 then mobile.substring(0, 3) + "****" + mobile.substring(7)
    else if null == mobile then "" else mobile
  }

  /** Sends a code and returns the updated challenge; errors never expose the code. */
  def send(challenge: MfaChallenge, username: String): Either[MfaChallengeError, MfaChallenge] = {
    if !channelAvailable then return Left(MfaChallengeError.SmsUnavailable)
    mobileOf(username) match {
      case None => Left(MfaChallengeError.SmsUnavailable)
      case Some(info) =>
        if challenge.smsSendCount >= maxSends then Left(MfaChallengeError.SmsLimit)
        else if challenge.smsSentAt > 0 && clock() - challenge.smsSentAt < resendSeconds * 1000L then {
          Left(MfaChallengeError.SmsTooFrequent)
        } else {
          val code = ("000000" + random.nextInt(1000000).toString).takeRight(6)
          challenge.smsMobile = Some(info.mobile)
          challenge.smsCodeHash = Some(hash(challenge.id, code))
          challenge.smsSentAt = clock()
          challenge.smsSendCount += 1
          val response = smsSender.get.send(Mobile(info.mobile, info.userName), smsContent(code))
          if response.isOk then {
            challengeService.save(challenge)
            Right(challenge)
          } else {
            challenge.smsCodeHash = None
            challengeService.save(challenge)
            Left(MfaChallengeError.SmsSendFailed)
          }
        }
    }
  }

  /** Verifies an SMS code and consumes the challenge immediately on success. */
  def verify(challenge: MfaChallenge, code: String): Either[MfaChallengeError, Unit] = {
    if challenge.phase == MfaChallengePhase.Consumed then return Left(MfaChallengeError.NotFound)
    if challenge.smsCodeHash.isEmpty then return Left(MfaChallengeError.SmsNotSent)
    if clock() - challenge.smsSentAt > ttlSeconds * 1000L then {
      challengeService.consume(challenge)
      return Left(MfaChallengeError.Expired)
    }
    if challenge.smsVerifyCount >= maxVerifies then {
      challengeService.consume(challenge)
      return Left(MfaChallengeError.Locked)
    }
    challenge.smsVerifyCount += 1
    val matched = null != code && MessageDigest.isEqual(
      hash(challenge.id, code.trim).getBytes(StandardCharsets.UTF_8),
      challenge.smsCodeHash.get.getBytes(StandardCharsets.UTF_8))
    if matched then {
      challengeService.consume(challenge)
      Right(())
    } else if challenge.smsVerifyCount >= maxVerifies then {
      challengeService.consume(challenge)
      Left(MfaChallengeError.Locked)
    } else {
      challengeService.save(challenge)
      Left(MfaChallengeError.InvalidCode)
    }
  }

  private def hash(challengeId: String, code: String): String = {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(hmacSecret)
    org.beangle.commons.codec.binary.Hex.encode(mac.doFinal((challengeId + ":" + code).getBytes(StandardCharsets.UTF_8)))
  }

  private def validMobile(mobile: String): Boolean = {
    mobile.length == 11 && mobile.startsWith("1") && mobile.forall(Character.isDigit)
  }

  private def smsContent(code: String): String = {
    s"您的验证码为${code}，${ttlSeconds / 60}分钟内有效。"
  }
}
