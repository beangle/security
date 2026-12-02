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

package org.beangle.ids.aot

import org.beangle.commons.aot.AotHintRegistrar
import org.beangle.ids.cas.*
import org.beangle.ids.mfa.*
import org.beangle.ids.service.{LoginRetryService, UserMobileProvider}

/** beangle-ids 的 GraalVM native-image 反射提示。 */
class IdsAotHints extends AotHintRegistrar {
  override def registering(): Unit = {
    hints.registerType(
      classOf[id.ServiceTicketIdGenerator],
      classOf[service.AbstractOAuthService],
      classOf[service.CasAppInfoProvider],
      classOf[service.CasService],
      classOf[service.OAuthService],
      classOf[service.QrcodeService],
      classOf[service.Services],
      classOf[ticket.DefaultServiceTicket],
      classOf[ticket.TicketCacheService],
      classOf[ticket.TicketRegistry],
      classOf[LoginRetryService],
      classOf[UserMobileProvider],
      classOf[MfaAuthenticationService],
      classOf[MfaChallenge],
      classOf[MfaChallengeService],
      classOf[MfaCredentialStore],
      classOf[MfaLoginViewModel],
      classOf[MfaMethodView],
      classOf[MfaPolicyProvider],
      classOf[MfaQrCodeRenderer],
      classOf[MfaSmsChallengeService],
      classOf[MfaTotpService],
      classOf[MfaVerifiedToken])
    registerSerialization()
    hints.registerType(classOf[UserMobileProvider.type])
    hints.registerEnum(classOf[MfaChallengeError])
    hints.registerEnum(classOf[MfaChallengePhase])
    hints.registerEnum(classOf[MfaMethod])
    hints.registerEnum(classOf[MfaVerifyResult])
  }

  /** MFA/扫码登录记录走 Redis + Java 序列化。
   *
   *  `MfaChallenge` 使用 `Externalizable` 显式写入基础类型和 UTF-8 字节，缓存中
   *  不会出现 Scala `Option`/`Set`/枚举对象；仅注册类本身及公共无参构造器。
   *  `QrcodeRecord` 同样是 `Externalizable`，需要公共无参构造器。
   */
  private def registerSerialization(): Unit = {
    hints.registerSerializable(classOf[MfaChallenge])
    hints.registerType(classOf[ticket.QrcodeRecord])
  }
}
