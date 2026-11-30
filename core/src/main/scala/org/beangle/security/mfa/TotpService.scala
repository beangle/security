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

package org.beangle.security.mfa

import org.beangle.cache.concurrent.ConcurrentMapCacheManager
import org.beangle.commons.bean.Initializing
import org.beangle.commons.cache.Cache

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import scala.compiletime.uninitialized

enum TotpVerifyResult {
  case Ok, Invalid, Replay
}

/** Time-based One-Time Password (TOTP) verifier.
 *
 *  TOTP is specified by RFC 6238 as an extension of the HMAC-based One-Time Password
 *  (HOTP) algorithm in RFC 4226. This implementation uses the default profile shared by
 *  most authenticator apps: HMAC-SHA1, a 30-second time step, six decimal digits and a
 *  +/- one step clock-skew window.
 *
 *  For each candidate time step the counter (Unix epoch seconds divided by 30) is encoded
 *  as an 8-byte big-endian value, HMAC-SHA1 is computed with the shared secret, and the
 *  code is obtained by RFC 4226 dynamic truncation. A successful code is accepted only once
 *  per user and time step. Replay state is kept in [[replayCache]]; inject a Redis-backed
 *  cache when several nodes verify the same users.
 *
 *  This service verifies existing secrets only. Secret generation, encryption and binding
 *  are separate concerns handled by [[TotpSecretGenerator]], `MfaSecretCipher` and the
 *  application's credential store.
 */
class TotpService extends Initializing {

  var timeStepSeconds: Int = 30
  var digits: Int = 6
  var window: Int = 1
  var clock: () => Long = () => System.currentTimeMillis()
  var replayCache: Cache[String, String] = uninitialized

  override def init(): Unit = {
    if (null == replayCache) replayCache = TotpService.inMemory()
  }

  def code(secret: Array[Byte]): String = codeAt(secret, clock())

  def codeAt(secret: Array[Byte], timestampMillis: Long): String = {
    codeAtStep(secret, timestampMillis / 1000 / timeStepSeconds)
  }

  /** Verifies a code; `username` is used to record the consumed time step and prevent replay. */
  def verify(username: String, secret: Array[Byte], code: String): TotpVerifyResult = {
    val candidate = if null == code then "" else code.trim
    if candidate.length != digits || !candidate.forall(Character.isDigit) then return TotpVerifyResult.Invalid
    val currentStep = clock() / 1000 / timeStepSeconds
    var result: TotpVerifyResult = TotpVerifyResult.Invalid
    var offset = -window
    while result == TotpVerifyResult.Invalid && offset <= window do {
      val step = currentStep + offset
      if codeAtStep(secret, step) == candidate then {
        val key = username + ":" + step
        result = if replayCache.putIfAbsent(key, "1") then TotpVerifyResult.Ok else TotpVerifyResult.Replay
      }
      offset += 1
    }
    result
  }

  /** Computes the RFC 6238 code for an absolute time step using RFC 4226 truncation. */
  private[mfa] def codeAtStep(secret: Array[Byte], step: Long): String = {
    val mac = Mac.getInstance("HmacSHA1")
    mac.init(new SecretKeySpec(secret, "HmacSHA1"))
    val hash = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array())
    val offset = hash(hash.length - 1) & 0x0f
    val binary = ((hash(offset) & 0x7f) << 24) |
      ((hash(offset + 1) & 0xff) << 16) |
      ((hash(offset + 2) & 0xff) << 8) |
      (hash(offset + 3) & 0xff)
    val otp = binary % math.pow(10, digits).toInt
    ("0" * digits + otp.toString).takeRight(digits)
  }
}

object TotpService {

  /** Process-local replay cache for tests and single-node deployments. */
  def inMemory(): Cache[String, String] = {
    new ConcurrentMapCacheManager("totp")
      .getCache("totp_replay", classOf[String], classOf[String])
  }
}
