import { useForm } from '@inertiajs/react'
import AuthCard from '~/components/auth/AuthCard'
import Input from '~/components/inputs/Input'
import StyledButton from '~/components/StyledButton'

export default function Setup({ error }: { error?: string }) {
  const form = useForm({ username: 'admin', password: '', password_confirmation: '' })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    form.post('/setup')
  }

  return (
    <AuthCard
      title="Create the admin account"
      subtitle="No administrator exists yet. The account you create now protects every admin page and API of this NOMAD."
      error={error}
    >
      <form onSubmit={submit} className="space-y-4">
        <Input
          name="username"
          label="Username"
          autoComplete="username"
          value={form.data.username}
          onChange={(e) => form.setData('username', e.target.value)}
          required
        />
        <Input
          name="password"
          label="Password"
          helpText="At least 12 characters."
          type="password"
          autoComplete="new-password"
          autoFocus
          value={form.data.password}
          onChange={(e) => form.setData('password', e.target.value)}
          required
        />
        <Input
          name="password_confirmation"
          label="Confirm password"
          type="password"
          autoComplete="new-password"
          value={form.data.password_confirmation}
          onChange={(e) => form.setData('password_confirmation', e.target.value)}
          required
        />
        <StyledButton type="submit" fullWidth loading={form.processing}>
          Create account
        </StyledButton>
      </form>
    </AuthCard>
  )
}
