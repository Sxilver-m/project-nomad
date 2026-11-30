import { DateTime } from 'luxon'
import { BaseModel, column, SnakeCaseNamingStrategy } from '@adonisjs/lucid/orm'
import { withAuthFinder } from '@adonisjs/auth/mixins/lucid'
import { compose } from '@adonisjs/core/helpers'
import hash from '@adonisjs/core/services/hash'

const AuthFinder = withAuthFinder(() => hash.use('scrypt'), {
  uids: ['username'],
  passwordColumnName: 'password',
})

/**
 * An administrator of this NOMAD instance. Every user has full admin rights; there are no roles.
 *
 * `certificate_subject` is the Common Name (CN) of the client certificate that may log this
 * user in when certificate authentication is enabled (AUTH_CERT_MODE). Null = password only.
 */
export default class User extends compose(BaseModel, AuthFinder) {
  static table = 'users'
  static namingStrategy = new SnakeCaseNamingStrategy()

  @column({ isPrimary: true })
  declare id: number

  @column()
  declare username: string

  @column({ serializeAs: null })
  declare password: string

  @column()
  declare certificate_subject: string | null

  @column.dateTime()
  declare last_login_at: DateTime | null

  @column.dateTime({ autoCreate: true })
  declare created_at: DateTime

  @column.dateTime({ autoCreate: true, autoUpdate: true })
  declare updated_at: DateTime
}
