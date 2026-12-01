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

package org.beangle.ids.cas.service

import org.beangle.commons.lang.Strings
import org.beangle.ids.cas.CasSetting
import org.beangle.security.authc._
import org.beangle.security.session.OvermaxSessionException
import scala.compiletime.uninitialized

class CasServiceImpl extends CasService {

  var setting: CasSetting = uninitialized
  private lazy val clients: Seq[String] = setting.clients.iterator
    .filter(client => Strings.isNotEmpty(client))
    .map(client => if (client.endsWith("/")) client.substring(0, client.length - 1) else client)
    .toList

  private val messages: Map[Class[?], String] = Map(
    classOf[AccountExpiredException] -> "账户过期",
    classOf[UsernameNotFoundException] -> "找不到该用户",
    classOf[BadCredentialException] -> "密码错误",
    classOf[LockedException] -> "账户被锁定",
    classOf[DisabledException] -> "账户被禁用",
    classOf[CredentialExpiredException] -> "密码过期",
    classOf[OvermaxSessionException] -> "超过最大人数上限"
  )

  override def getMesage(e: Exception): String = {
    messages.getOrElse(e.getClass, e.getMessage)
  }

  override def isValidClient(url: String): Boolean = {
    if (Strings.isEmpty(url)) {
      true
    } else {
      clients.exists(client => matchesClient(url, client))
    }
  }

  private def matchesClient(url: String, client: String): Boolean = {
    url == client || matchesPath(url, client) || matchesPort(url, client)
  }

  private def matchesPath(url: String, client: String): Boolean = {
    url.length > client.length && url.startsWith(client) && url.charAt(client.length) == '/'
  }

  private def matchesPort(url: String, client: String): Boolean = {
    val portStart = client.length + 1
    if (url.length <= portStart || !url.startsWith(client) || url.charAt(client.length) != ':') {
      false
    } else {
      var index = portStart
      while (index < url.length && url.charAt(index).isDigit) {
        index += 1
      }
      index > portStart && (index == url.length || url.charAt(index) == '/' || url.charAt(index) == '?' || url.charAt(index) == '#')
    }
  }
}
