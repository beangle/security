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

import scala.compiletime.uninitialized

/** Explicit states in the second-factor challenge lifecycle. */
enum MfaChallengePhase {
  case Selecting, Verifying, Consumed
}

/** Finite error set for the login page; callers branch on it instead of parsing messages. */
enum MfaChallengeError(val message: String) {
  case NotFound extends MfaChallengeError("登录状态已失效，请重新输入密码")
  case Expired extends MfaChallengeError("登录状态已过期，请重新输入密码")
  case Locked extends MfaChallengeError("错误次数过多，请重新输入密码")
  case MethodNotAllowed extends MfaChallengeError("不支持或未启用的验证方式")
  case SmsUnavailable extends MfaChallengeError("短信验证不可用")
  case SmsTooFrequent extends MfaChallengeError("发送过于频繁，请稍后再试")
  case SmsLimit extends MfaChallengeError("短信发送次数已达上限，请改用其他方式")
  case SmsNotSent extends MfaChallengeError("尚未发送短信验证码")
  case SmsSendFailed extends MfaChallengeError("短信发送失败，请稍后再试")
  case InvalidCode extends MfaChallengeError("验证码错误")
  case NoMethod extends MfaChallengeError("没有可用的二次验证方式，请联系管理员")
}

/** One login attempt has one challenge; TOTP and SMS share TTL, failure count and consumption state.
 *
 *  Only ciphertext or digests are stored: `pendingSecret` is AES-GCM ciphertext and
 *  `smsCodeHash` is an HMAC digest.
 */
class MfaChallenge extends Serializable {

  var id: String = uninitialized
  var username: String = uninitialized
  var service: Option[String] = None
  var methods: Set[MfaMethod] = Set.empty
  /** Pending TOTP secret during first-time binding (AES-GCM ciphertext). */
  var pendingSecret: Option[String] = None
  var phase: MfaChallengePhase = MfaChallengePhase.Selecting
  /** SMS target for masked display only; the full number is not persisted in the challenge. */
  var smsMobile: Option[String] = None
  /** HMAC-SHA256 digest of the SMS code. */
  var smsCodeHash: Option[String] = None
  var smsSentAt: Long = 0
  var smsSendCount: Int = 0
  var smsVerifyCount: Int = 0
  var failures: Int = 0
  var createdAt: Long = 0
  /** Password strength/expiry reason; after MFA success the original redirect semantics apply. */
  var editMessage: Option[String] = None
}
