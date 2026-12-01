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

package org.beangle.ids.cas

import org.beangle.commons.bean.Initializing
import org.beangle.commons.lang.Strings

import scala.compiletime.uninitialized

/** Cas 服务设置
 *
 */
class CasSetting extends Initializing {
  /** 是否登录界面启用验证码 */
  var enableCaptcha: Boolean = uninitialized
  /** 登录界面是否显示Local/Remote选项 */
  var displayLoginSwitch: Boolean = uninitialized
  /** 防止跨站攻击的key，用于加密生成cookie */
  var key: String = uninitialized
  /** 本站的源地址 */
  var origin: String = uninitialized
  /** 是否强制使用https */
  var forceHttps: Boolean = uninitialized
  /** 是否检查密码强度 */
  var checkPasswordStrength: Boolean = uninitialized
  /** 允许的客户端地址。完整匹配、子路径，或未指定端口时允许任意数字端口。 */
  var clients: List[String] = List.empty[String]

  override def init(): Unit = {
    clients = Option(clients).getOrElse(List.empty[String]).iterator
      .filter(client => Strings.isNotEmpty(client))
      .map(client => if (client.endsWith("/")) client.substring(0, client.length - 1) else client)
      .toList
  }

  /** 其他SSO登录地址 */
  var remoteLoginUrl: Option[String] = None
  /** 其他SSO退出地址 */
  var remoteLogoutUrl: Option[String] = None
  /** 本地密码是否是只读 */
  var passwordReadOnly: Boolean = uninitialized
  /** 是否启用短信验证码登录 */
  var enableSmsLogin: Boolean = uninitialized
  /** 是否启用扫码登录 */
  var enableQrcodeLogin: Boolean = true
  /** 扫码票据有效期，单位秒 */
  var qrcodeExpireSeconds: Int = 180
}
