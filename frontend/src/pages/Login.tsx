import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { loginSchema, type LoginValues } from "../validation";
import { Button, Field, Input } from "../atoms";
import { button, cx } from "../ui";

export function Login({ providers, error, onLogin, returnTo, saving }: { returnTo: string; saving: boolean; providers: { sso: boolean; local: boolean }; error: string; onLogin: (values: LoginValues) => Promise<void> }) {
  const { register, handleSubmit, formState: { errors } } = useForm<LoginValues>({ resolver: zodResolver(loginSchema), defaultValues: { email: "", password: "" } });
  return (
    <main className="grid min-h-screen grid-cols-1 bg-bg md:grid-cols-[minmax(300px,0.9fr)_minmax(400px,1.1fr)]">
      <section className="relative flex min-h-[275px] flex-col overflow-hidden bg-deep px-6 py-6 text-[#eef7f2] md:min-h-screen md:px-11 md:py-7">
        <div className="relative z-10 flex items-center gap-2.5 font-display text-2xl font-bold">
          <span className="grid size-8 place-items-center rounded-[10px] bg-mint text-lg text-deep">i</span>infraops
        </div>
        <div className="relative z-10 my-auto max-w-[420px]">
          <div className="flex items-center gap-2 text-[9px] font-bold uppercase tracking-widest text-[#95cbb7]"><span className="size-1.5 rounded-full bg-accent" /> Operaciones bajo control</div>
          <h1 className="my-4 font-display text-[35px] font-bold leading-tight tracking-tight text-white md:text-[58px]">Tu infraestructura,<br /><em className="text-mint not-italic">bajo una sola vista.</em></h1>
          <p className="max-w-[335px] text-[13px] leading-relaxed text-[#aec5be]">Consulta servidores y aprueba cambios con trazabilidad desde un único punto.</p>
        </div>
        <div className="relative z-10 text-[10px] text-[#89aaa2]">Conexiones protegidas por TLS · Acceso por usuario</div>
      </section>

      <section className="relative grid min-h-[430px] place-items-center p-6">
        <div className="w-full max-w-[420px] rounded-2xl border border-line bg-paper p-8 shadow-[0_18px_55px_rgba(17,52,53,0.09)]">
          <span className="text-[10px] font-bold uppercase tracking-widest text-brand">Espacio de trabajo</span>
          <h2 className="mb-1.5 mt-2 font-display text-[31px] font-bold text-ink">Inicia sesión</h2>
          <p className="mb-5 text-sm text-muted">Usa la cuenta corporativa de tu empresa.</p>
          {providers.sso
            ? <a className={cx(button.primary, "w-full")} href={`/auth/oidc?returnTo=${encodeURIComponent(returnTo)}`}>Continuar con SSO corporativo</a>
            : <p className="text-[11px] text-muted">Configura el cliente OIDC para activar SSO.</p>}
          {providers.local && <>
            <div className="my-5 flex items-center gap-3 text-[9px] whitespace-nowrap text-muted"><span className="h-px flex-1 bg-line" />o entra con una cuenta de pruebas<span className="h-px flex-1 bg-line" /></div>
            <form className="grid gap-3" onSubmit={handleSubmit(onLogin)}>
              <Field label="Correo electrónico" error={errors.email?.message}>
                <Input type="email" autoComplete="username" placeholder="root@infraops.test" {...register("email")} />
              </Field>
              <Field label="Contraseña de pruebas" error={errors.password?.message}>
                <Input type="password" autoComplete="current-password" {...register("password")} />
              </Field>
              <Button variant="dark" type="submit" disabled={saving}>Iniciar sesión local</Button>
              <p className="m-0 text-[9px] leading-relaxed text-muted">Perfiles de prueba: root, admin, operator y reader. Contraseña definida por LOCAL_TEST_PASSWORD.</p>
            </form>
          </>}
          {error && <p className="mt-3 text-[11px] text-[#a34435]" role="alert">{error}</p>}
        </div>
        <span className="absolute bottom-4 right-0 left-0 text-center text-[9px] text-muted">InfraOps MCP · instalación de empresa</span>
      </section>
    </main>
  );
}
