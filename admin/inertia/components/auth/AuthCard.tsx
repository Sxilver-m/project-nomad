import { Head } from '@inertiajs/react'

/** Minimal standalone frame for the login and first-run pages (no app chrome, no API calls). */
export default function AuthCard({
  title,
  subtitle,
  error,
  children,
}: {
  title: string
  subtitle?: string
  error?: string
  children: React.ReactNode
}) {
  return (
    <div className="min-h-screen flex items-center justify-center bg-surface-secondary px-4">
      <Head title={title} />
      <div className="w-full max-w-sm rounded-lg bg-surface-primary p-8 shadow">
        <h1 className="text-2xl font-semibold text-text-primary">{title}</h1>
        {subtitle && <p className="mt-2 text-sm text-text-muted">{subtitle}</p>}
        {error && (
          <p role="alert" className="mt-4 rounded bg-red-100 px-3 py-2 text-sm text-red-800">
            {error}
          </p>
        )}
        <div className="mt-6">{children}</div>
      </div>
    </div>
  )
}
