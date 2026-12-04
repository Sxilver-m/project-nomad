import { useForm } from '@inertiajs/react'
import AuthCard from '~/components/auth/AuthCard'
import Input from '~/components/inputs/Input'
import StyledButton from '~/components/StyledButton'

interface Props {
  next: string
  error?: string
  passwordLoginEnabled: boolean
  certificateLoginEnabled: boolean
}

export default function Login({ next, error, passwordLoginEnabled, certificateLoginEnabled }: Props) {
  const form = useForm({ username: '', password: '', next })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    form.post('/login', { onFinish: () => form.setData('password', '') })
  }

  return (
    <AuthCard
      title="Sign in"
      subtitle="Administration of this Project NOMAD requires an account."
      error={error}
    >
      {passwordLoginEnabled ? (
        <form onSubmit={submit} className="space-y-4">
          <Input
            name="username"
            label="Username"
            autoComplete="username"
            autoFocus
            value={form.data.username}
            onChange={(e) => form.setData('username', e.target.value)}
            required
          />
          <Input
            name="password"
            label="Password"
            type="password"
            autoComplete="current-password"
            value={form.data.password}
            onChange={(e) => form.setData('password', e.target.value)}
            required
          />
          <StyledButton type="submit" fullWidth loading={form.processing}>
            Sign in
          </StyledButton>
        </form>
      ) : (
        <p className="text-sm text-text-primary">Password sign-in is disabled.</p>
      )}
      {certificateLoginEnabled && (
        <p className="mt-6 text-sm text-text-muted">
          Certificate sign-in is enabled: if your browser holds a client certificate registered for
          your account, reload this page with it selected.
        </p>
      )}
    </AuthCard>
  )
}
