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

import org.beangle.ids.cas.CasSetting
import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

class CasServiceImplTest extends AnyFunSuite, Matchers {

  private def service(clients: String*): CasServiceImpl = {
    val setting = new CasSetting
    setting.clients = clients.toList
    setting.init()
    val service = new CasServiceImpl
    service.setting = setting
    service
  }

  test("empty service is allowed") {
    service().isValidClient(null) should be(true)
    service().isValidClient("") should be(true)
  }

  test("clients are normalized when initialized") {
    val setting = new CasSetting
    setting.clients = List("http://localhost/", "", "http://127.0.0.1:8080/")
    setting.init()
    setting.clients should be(List("http://localhost", "http://127.0.0.1:8080"))
  }

  test("service must equal or be under an allowed client") {
    service("http://127.0.0.1:8080").isValidClient("http://127.0.0.1:8080") should be(true)
    service("http://127.0.0.1:8080").isValidClient("http://127.0.0.1:8080/app") should be(true)
    service("http://127.0.0.1:8080").isValidClient("http://127.0.0.2:8080/app") should be(false)
  }

  test("client prefix requires a path boundary") {
    service("http://192.168.1.10").isValidClient("http://192.168.1.10.evil.com/app") should be(false)
    service("http://192.168.1.10").isValidClient("http://192.168.1.10:8080/app") should be(true)
    service("http://192.168.1.10").isValidClient("http://192.168.1.10/app") should be(true)
  }

  test("port and scheme are part of the client") {
    service("https://192.168.1.10:8443").isValidClient("https://192.168.1.10:8443/cas/callback?x=1") should be(true)
    service("https://192.168.1.10:8443").isValidClient("http://192.168.1.10:8443/cas/callback") should be(false)
    service("https://192.168.1.10:8443").isValidClient("https://192.168.1.10:8444/cas/callback") should be(false)
  }

  test("client without port allows numeric ports") {
    service("http://localhost").isValidClient("http://localhost:9090") should be(true)
    service("http://localhost").isValidClient("http://localhost:9090/app") should be(true)
    service("http://localhost").isValidClient("http://localhost:9090?x=1") should be(true)
    service("http://localhost").isValidClient("http://localhost:abc/app") should be(false)
    service("http://localhost").isValidClient("http://localhost:9090.evil.com/app") should be(false)
  }

  test("trailing slash in client configuration is ignored") {
    service("http://192.168.1.10:8080/").isValidClient("http://192.168.1.10:8080") should be(true)
    service("http://192.168.1.10:8080/").isValidClient("http://192.168.1.10:8080/app") should be(true)
  }

  test("empty client entries are ignored") {
    service("").isValidClient("http://localhost:8080/app") should be(false)
  }

  test("host-only client does not match a full service url") {
    service("app.example.com").isValidClient("http://app.example.com/app") should be(false)
  }
}
