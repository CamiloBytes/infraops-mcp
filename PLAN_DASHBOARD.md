# Mejora del tablero de InfraOps

## Objetivo

Mejorar la página de resumen con métricas operativas, gráficas y una tabla interactiva PrimeReact, usando solo los datos que ya entrega el frontend y respetando permisos y alcance.

## Archivos involucrados

- `frontend/package.json`
- `pnpm-lock.yaml`
- `frontend/src/main.tsx`
- `frontend/src/pages/DashboardPages.tsx`
- `frontend/src/molecules/ServerRow.tsx` (retirado al sustituir la tabla estática)
- `frontend/src/styles.css`
- `REGLAS_DESARROLLO.md`
- `CONTEXTO.md`

## Estado

Implementación realizada. PrimeReact DataTable muestra el inventario con orden y paginación; Chart presenta actividad diaria reciente y estados de solicitudes. Los indicadores se calculan desde los datos consultados por la ruta. PrimeIcons proporciona iconos para los controles de tabla.

## Validación

- `corepack pnpm install --filter @infraops/frontend` finalizó correctamente y actualizó el lockfile.
- Build/typecheck pendientes; no se ejecutaron.
