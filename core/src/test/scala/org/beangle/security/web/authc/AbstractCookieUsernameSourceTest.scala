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

package org.beangle.security.web.authc

import jakarta.servlet.http.{Cookie, HttpServletRequest}
import org.mockito.Mockito.{mock, when}
import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

class AbstractCookieUsernameSourceTest extends AnyFunSuite, Matchers {

  private def source(name: String): AbstractCookieUsernameSource = {
    new AbstractCookieUsernameSource {
      this.cookieName = name

      override def resolveUser(request: HttpServletRequest, credential: Any): Option[String] = {
        Some(credential.toString)
      }
    }
  }

  test("obtain credential from matching cookie") {
    val request = mock(classOf[HttpServletRequest])
    when(request.getCookies).thenReturn(Array(new Cookie("login", "admin"), new Cookie("other", "guest")))

    source("login").getCredential(request) should be(Some("admin"))
  }

  test("return none when no cookie matches") {
    val request = mock(classOf[HttpServletRequest])
    when(request.getCookies).thenReturn(Array(new Cookie("other", "guest")))

    source("login").getCredential(request) should be(None)
  }

  test("return none when request has no cookies") {
    val request = mock(classOf[HttpServletRequest])
    when(request.getCookies).thenReturn(null: Array[Cookie])

    source("login").getCredential(request) should be(None)
  }
}
