import { BaseCommand, args, flags } from '@adonisjs/core/ace'
import type { CommandOptions } from '@adonisjs/core/types/ace'

/**
 * Manage admin accounts from the host, e.g. to recover a lost password:
 *
 *   docker exec -it nomad_admin node ace auth:user admin --password
 *   docker exec -it nomad_admin node ace auth:user alice --password --cert-cn "alice.nomad"
 *   docker exec -it nomad_admin node ace auth:user alice --delete
 *   docker exec -it nomad_admin node ace auth:user --list
 */
export default class AuthUser extends BaseCommand {
  static commandName = 'auth:user'
  static description =
    'Create or update an admin account (password, client-certificate CN), list or delete accounts'

  @args.string({ description: 'Username', required: false })
  declare username?: string

  @flags.boolean({ description: 'Prompt for a new password (required when creating a user)' })
  declare password: boolean

  @flags.string({
    description: 'Client certificate Common Name allowed to log in as this user ("" to remove)',
  })
  declare certCn?: string

  @flags.boolean({ description: 'Delete the user' })
  declare delete: boolean

  @flags.boolean({ description: 'List users' })
  declare list: boolean

  static options: CommandOptions = { startApp: true }

  async run() {
    const { default: User } = await import('#models/user')

    if (this.list) {
      const users = await User.query().orderBy('id')
      const table = this.ui.table().head(['Username', 'Certificate CN', 'Last login'])
      for (const u of users) {
        table.row([u.username, u.certificate_subject ?? '-', u.last_login_at?.toISO() ?? 'never'])
      }
      table.render()
      return
    }

    if (!this.username) {
      this.logger.error('Pass a username, or --list')
      this.exitCode = 1
      return
    }

    let user = await User.findBy('username', this.username)

    if (this.delete) {
      if (!user) return this.logger.warning(`No user "${this.username}"`)
      await user.delete()
      return this.logger.success(`Deleted "${this.username}"`)
    }

    if (!user && !this.password) {
      this.logger.error('Creating a user needs --password')
      this.exitCode = 1
      return
    }

    let newPassword: string | undefined
    if (this.password) {
      newPassword = await this.prompt.secure('New password (min. 12 characters)', {
        validate: (v) => (v.length >= 12 ? true : 'At least 12 characters'),
      })
      const confirm = await this.prompt.secure('Repeat the password')
      if (confirm !== newPassword) {
        this.logger.error('Passwords do not match')
        this.exitCode = 1
        return
      }
    }

    const created = !user
    user = user ?? new User()
    user.username = this.username
    if (newPassword) user.password = newPassword
    if (this.certCn !== undefined) user.certificate_subject = this.certCn.trim() || null
    await user.save()
    this.logger.success(`${created ? 'Created' : 'Updated'} "${user.username}"`)
  }
}
