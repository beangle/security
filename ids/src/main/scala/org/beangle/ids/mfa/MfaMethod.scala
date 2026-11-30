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

/** Second factor supported by the login flow. */
enum MfaMethod {
  case Totp, Sms

  def text: String = this match {
    case Totp => "totp"
    case Sms => "sms"
  }

  def label: String = this match {
    case Totp => "动态验证码"
    case Sms => "短信验证码"
  }
}

object MfaMethod {

  def of(text: String): Option[MfaMethod] = {
    if null == text then None
    else
      text.trim.toLowerCase match {
        case "totp" => Some(MfaMethod.Totp)
        case "sms" => Some(MfaMethod.Sms)
        case _ => None
      }
  }

  /** Parses a comma-separated method list, ignoring blanks and unknown items. */
  def parse(text: String): Set[MfaMethod] = {
    if null == text then Set.empty
    else text.split(",").iterator.flatMap(x => of(x)).toSet
  }

  def join(methods: Iterable[MfaMethod]): String = {
    methods.map(_.text).toSeq.distinct.sorted.mkString(",")
  }
}
