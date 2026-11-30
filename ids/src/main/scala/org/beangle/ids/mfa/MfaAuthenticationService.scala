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
import org.beangle.security.mfa.{MfaSecretCipher, TotpSecretGenerator, TotpService, TotpVerifyResult}
import org.beangle.security.session.Session
import scala.compiletime.uninitialized

/** Result of second-factor verification; the Action only branches on these three cases. */
enum MfaVerifyResult {
  case Success(username: String, service: Option[String], editMessage: Option[String])
  case Retry(error: String, view: MfaLoginViewModel)
  case Restart(service: Option[String], error: String)
}

/** Login-flow orchestration: policy availability, challenge suspension, SMS sending,
 *  TOTP/SMS verification and one-time consumption.
 *
 *  It does not check passwords or create sessions; those stay in the host login action.
 */
class MfaAuthenticationService {

  var policyProvider: MfaPolicyProvider = uninitialized
  var credentialStore: MfaCredentialStore = uninitialized
  var challengeService: MfaChallengeService = uninitialized
  var totpService: TotpService = uninitialized
  var secretGenerator: TotpSecretGenerator = uninitialized
  var smsService: MfaSmsChallengeService = uninitialized
  var qrRenderer: MfaQrCodeRenderer = uninitialized
  var loginRetryService: LoginRetryService = uninitialized
  var cipher: MfaSecretCipher = uninitialized

  def policyEnabled: Boolean = policyProvider.enabled

  /** When MFA is enabled, non-page password login is rejected before password checking. */
  def rejectNonPageLogin(isService: Boolean): Boolean = isService && policyEnabled

  def suspend(username: String, service: Option[String], editMessage: Option[String]): Either[MfaChallengeError, MfaLoginViewModel] = {
    val methods = policyProvider.methods.filter(method => available(username, method))
    if methods.isEmpty then {
      Left(MfaChallengeError.NoMethod)
    } else {
      val pendingSecret =
        if methods.contains(MfaMethod.Totp) && !credentialStore.hasTotp(username) then {
          Some(cipher.encrypt(Base32.encode(secretGenerator.generate())))
        } else None
      val challenge = challengeService.create(username, service, methods, pendingSecret, editMessage)
      Right(view(challenge, None))
    }
  }

  def viewModel(challengeId: String): Either[MfaChallengeError, MfaLoginViewModel] = {
    challengeService.load(challengeId).map(challenge => view(challenge, None))
  }

  def sendSms(challengeId: String): Either[MfaChallengeError, MfaLoginViewModel] = {
    challengeService.load(challengeId) match {
      case Left(error) => Left(error)
      case Right(challenge) =>
        challengeService.begin(challenge, MfaMethod.Sms) match {
          case Left(error) => Left(error)
          case Right(challenging) => smsService.send(challenging, challenging.username).map(updated => view(updated, None))
        }
    }
  }

  def verify(challengeId: String, methodText: String, code: String, agent: Session.Agent): MfaVerifyResult = {
    challengeService.load(challengeId) match {
      case Left(error) => MfaVerifyResult.Restart(None, error.message)
      case Right(challenge) =>
        MfaMethod.of(methodText) match {
          case None => MfaVerifyResult.Retry(MfaChallengeError.MethodNotAllowed.message, view(challenge, Some(MfaChallengeError.MethodNotAllowed)))
          case Some(method) =>
            challengeService.begin(challenge, method) match {
              case Left(error) => MfaVerifyResult.Retry(error.message, view(challenge, Some(error)))
              case Right(challenging) =>
                method match {
                  case MfaMethod.Totp => verifyTotp(challenging, code, agent)
                  case MfaMethod.Sms => verifySms(challenging, code, agent)
                }
            }
        }
    }
  }

  private def verifyTotp(challenge: MfaChallenge, code: String, agent: Session.Agent): MfaVerifyResult = {
    val pendingSecret = challenge.pendingSecret.map(cipher.decrypt).map(Base32.decode)
    val secret = credentialStore.secretOf(challenge.username).orElse(pendingSecret)
    secret match {
      case None => MfaVerifyResult.Retry(MfaChallengeError.MethodNotAllowed.message, view(challenge, Some(MfaChallengeError.MethodNotAllowed)))
      case Some(bytes) =>
        totpService.verify(challenge.username, bytes, code) match {
          case TotpVerifyResult.Ok =>
            if pendingSecret.nonEmpty then credentialStore.bindTotp(challenge.username, bytes)
            challengeService.consume(challenge)
            MfaVerifyResult.Success(challenge.username, challenge.service, challenge.editMessage)
          case TotpVerifyResult.Replay => fail(challenge, MfaChallengeError.InvalidCode, agent)
          case TotpVerifyResult.Invalid => fail(challenge, MfaChallengeError.InvalidCode, agent)
        }
    }
  }

  private def verifySms(challenge: MfaChallenge, code: String, agent: Session.Agent): MfaVerifyResult = {
    smsService.verify(challenge, code) match {
      case Right(_) =>
        MfaVerifyResult.Success(challenge.username, challenge.service, challenge.editMessage)
      case Left(error) =>
        error match {
          case MfaChallengeError.Locked | MfaChallengeError.Expired =>
            MfaVerifyResult.Restart(challenge.service, error.message)
          case _ => fail(challenge, error, agent)
        }
    }
  }

  private def fail(challenge: MfaChallenge, error: MfaChallengeError, agent: Session.Agent): MfaVerifyResult = {
    if null != loginRetryService then loginRetryService.incFailCount(challenge.username, agent)
    challengeService.recordFailure(challenge) match {
      case Left(recordError) => MfaVerifyResult.Restart(challenge.service, recordError.message)
      case Right(updated) => MfaVerifyResult.Retry(error.message, view(updated, Some(error)))
    }
  }

  private def available(username: String, method: MfaMethod): Boolean = {
    method match {
      case MfaMethod.Totp => true
      case MfaMethod.Sms => smsService.available(username)
    }
  }

  private def view(challenge: MfaChallenge, error: Option[MfaChallengeError]): MfaLoginViewModel = {
    val views = challenge.methods.toSeq.sortBy(_.ordinal).map {
      case MfaMethod.Totp =>
        new MfaMethodView(MfaMethod.Totp, credentialStore.hasTotp(challenge.username),
          qrDataUri(challenge), None, smsSent = false)
      case MfaMethod.Sms =>
        val masked = smsService.mobileOf(challenge.username).map(info => smsService.mask(info.mobile))
        new MfaMethodView(MfaMethod.Sms, bound = true, None, masked, challenge.smsCodeHash.nonEmpty)
    }
    new MfaLoginViewModel(challenge.id, views, error.map(_.message), smsService.channelAvailable)
  }

  private def qrDataUri(challenge: MfaChallenge): Option[String] = {
    challenge.pendingSecret.map { encrypted =>
      val secret = Base32.decode(cipher.decrypt(encrypted))
      qrRenderer.dataUri(qrRenderer.otpauthUrl(policyProvider.issuer, challenge.username, secret))
    }
  }
}
