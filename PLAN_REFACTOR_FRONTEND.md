# Refactor del frontend

## Objetivo

Aplicar el estilo de React Router DOM mostrado por el usuario en TechNova, introducir Tailwind y validaciones Zod, y reemplazar los descartes de promesas con estados de ejecución explícitos.

## Archivos involucrados

- `frontend/src/main.tsx`, `frontend/src/App.tsx`, `frontend/src/routes/Router.tsx`, `frontend/src/routes/session.tsx`, `frontend/src/routes/panel.tsx`
- `frontend/src/pages/Dashboard.tsx`, `frontend/src/pages/DashboardPages.tsx`, `frontend/src/pages/CloudPage.tsx`, `frontend/src/pages/Login.tsx`, `frontend/src/pages/ServerDetailsPage.tsx`
- `frontend/src/organisms/CloudDiscovery.tsx`, `frontend/src/organisms/CloudRequests.tsx`, `frontend/src/organisms/CloudConnectionForm.tsx`
- `frontend/src/templates/DashboardLayout.tsx`, `frontend/src/hooks/useInventory.ts`, `frontend/src/hooks/useQuery.ts`, `frontend/src/hooks/useSession.ts`, `frontend/src/validation.ts`
- `frontend/src/styles.css`, `frontend/vite.config.ts`, `frontend/package.json`, `pnpm-lock.yaml`
- `AGENTS.md`, `REGLAS_DESARROLLO.md`, `CONTEXTO.md`

## Estado

Refactor aplicado. La preferencia de rutas del usuario queda registrada en `AGENTS.md` y se tomó como referencia para el router de InfraOps.

## Validación

- `corepack pnpm install --filter @infraops/frontend`: completado.
- `corepack pnpm --filter @infraops/frontend run build`: completado con TypeScript y Vite; Vite informó un aviso de tamaño de bundle.
