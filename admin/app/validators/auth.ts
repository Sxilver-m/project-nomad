import vine from '@vinejs/vine'

export const loginValidator = vine.compile(
  vine.object({
    username: vine.string().trim().minLength(1).maxLength(64),
    password: vine.string().minLength(1).maxLength(256),
    next: vine.string().maxLength(2048).optional(),
  })
)

export const setupValidator = vine.compile(
  vine.object({
    username: vine
      .string()
      .trim()
      .minLength(3)
      .maxLength(64)
      .regex(/^[a-zA-Z0-9._-]+$/),
    password: vine.string().minLength(12).maxLength(256).confirmed({ confirmationField: 'password_confirmation' }),
  })
)
